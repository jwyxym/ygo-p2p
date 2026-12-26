package cn.garymb.iroh;

import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.xml.sax.SAXException;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * UDP port mapping through PCP, NAT-PMP and UPnP, following iroh's portmapper. It only maps the endpoint's IPv4 UDP
 * socket; if the router exposes no mapping protocol the feature is quietly skipped. PCP is preferred, then
 * NAT-PMP, then UPnP, as in iroh.
 *
 * The protocol frames are implemented directly in Java. UPnP needs an HTTP client (OkHttp is already a dependency
 * of this module), while PCP and NAT-PMP are single UDP requests to the default gateway on port 5351.
 */
final class PortMapper {

	private static final Logger LOG = Logger.getLogger(PortMapper.class.getName());
	private static final int SERVER_PORT = 5351;
	private static final int PCP_VERSION = 2;
	private static final int PCP_OPCODE_MAP = 1;
	private static final int PCP_UDP = 17;
	private static final int PCP_LIFETIME = 3600;
	private static final int NAT_PMP_LIFETIME = 7200;
	private static final int UPNP_LEASE = 7200;
	private static final long UPNP_HALF_LIFETIME_MILLIS = 3600L * 1000;
	private static final int REQUEST_TIMEOUT_MILLIS = 500;
	private static final int UPNP_SEARCH_TIMEOUT_MILLIS = 1000;
	private static final String UPNP_DESCRIPTION = "iroh-portmap";
	private static final SecureRandom RANDOM = new SecureRandom();
	private static final OkHttpClient HTTP = new OkHttpClient.Builder()
			.proxy(Proxy.NO_PROXY)
			.connectTimeout(1500, TimeUnit.MILLISECONDS)
			.readTimeout(1500, TimeUnit.MILLISECONDS)
			.writeTimeout(1500, TimeUnit.MILLISECONDS)
			.build();

	private PortMapper() {
	}

	interface Mapping {
		InetSocketAddress external();

		long halfLifeMillis();

		void release();
	}

	/**
	 * Tries to map {@code localPort} on the local IPv4 address. {@code preferred} is the previous external address,
	 * used to ask for the same port when renewing; it may be null. A null gateway skips PCP and NAT-PMP.
	 */
	static Mapping map(InetAddress localIp, int localPort, InetAddress gateway, InetSocketAddress preferred) {
		if (!(LocalNetwork.canonical(localIp) instanceof Inet4Address) || localPort < 1 || localPort > 65535) {
			return null;
		}
		Inet4Address local = (Inet4Address) LocalNetwork.canonical(localIp);
		Inet4Address route = gateway == null ? null : (Inet4Address) LocalNetwork.canonical(gateway);
		InetSocketAddress want = preferred == null ? null : LocalNetwork.canonical(preferred);
		if (route != null) {
			try {
				return PcpMapping.create(local, localPort, route, want);
			}
			catch (IOException e) {
				LOG.log(Level.FINE, "PCP mapping failed", e);
			}
			try {
				return NatPmpMapping.create(local, localPort, route, want);
			}
			catch (IOException e) {
				LOG.log(Level.FINE, "NAT-PMP mapping failed", e);
			}
		}
		try {
			return UpnpMapping.create(local, localPort, want);
		}
		catch (IOException e) {
			LOG.log(Level.FINE, "UPnP mapping failed", e);
		}
		return null;
	}

	private static byte[] udpRequest(Inet4Address localIp, Inet4Address gateway, byte[] request, int timeoutMillis)
			throws IOException {
		try (DatagramSocket socket = new DatagramSocket(new InetSocketAddress(localIp, 0))) {
			socket.connect(new InetSocketAddress(gateway, SERVER_PORT));
			socket.setSoTimeout(timeoutMillis);
			socket.send(new DatagramPacket(request, request.length));
			byte[] buffer = new byte[256];
			DatagramPacket response = new DatagramPacket(buffer, buffer.length);
			socket.receive(response);
			byte[] result = new byte[response.getLength()];
			System.arraycopy(response.getData(), response.getOffset(), result, 0, result.length);
			return result;
		}
	}

	private static void udpSend(Inet4Address localIp, Inet4Address gateway, byte[] request) {
		try (DatagramSocket socket = new DatagramSocket(new InetSocketAddress(localIp, 0))) {
			socket.connect(new InetSocketAddress(gateway, SERVER_PORT));
			socket.send(new DatagramPacket(request, request.length));
		}
		catch (IOException e) {
			LOG.log(Level.FINE, "port mapping notification failed", e);
		}
	}

	private static byte[] mappedIpv4(Inet4Address address) {
		byte[] bytes = new byte[16];
		bytes[10] = (byte) 0xff;
		bytes[11] = (byte) 0xff;
		System.arraycopy(address.getAddress(), 0, bytes, 12, 4);
		return bytes;
	}

	private static Inet4Address ipv4FromMapped(byte[] bytes, int offset) throws IOException {
		byte[] all = new byte[16];
		System.arraycopy(bytes, offset, all, 0, 16);
		try {
			InetAddress canonical = LocalNetwork.canonical(InetAddress.getByAddress(all));
			if (!(canonical instanceof Inet4Address)) {
				throw new IOException("mapping response contains a non-IPv4 address");
			}
			return (Inet4Address) canonical;
		}
		catch (UnknownHostException e) {
			throw new IOException("invalid mapped IPv4 address", e);
		}
	}

	private static final class PcpMapping implements Mapping {
		private final Inet4Address localIp;
		private final int localPort;
		private final Inet4Address gateway;
		private final byte[] nonce;
		private final InetSocketAddress external;
		private final long halfLifeMillis;

		private PcpMapping(Inet4Address localIp, int localPort, Inet4Address gateway, byte[] nonce,
						   InetSocketAddress external, long lifetimeSeconds) {
			this.localIp = localIp;
			this.localPort = localPort;
			this.gateway = gateway;
			this.nonce = nonce;
			this.external = external;
			this.halfLifeMillis = Math.max(1000, lifetimeSeconds * 500);
		}

		static PcpMapping create(Inet4Address localIp, int localPort, Inet4Address gateway, InetSocketAddress preferred)
				throws IOException {
			byte[] nonce = new byte[12];
			RANDOM.nextBytes(nonce);
			int externalPort = preferred == null ? 0 : preferred.getPort();
			Inet4Address externalIp = preferred == null ? null
					: (Inet4Address) LocalNetwork.canonical(preferred.getAddress());
			byte[] response = udpRequest(localIp, gateway,
					mappingRequest(localIp, nonce, localPort, externalPort, externalIp, PCP_LIFETIME),
					REQUEST_TIMEOUT_MILLIS);
			if (response.length < 60 || (response[0] & 0xff) != PCP_VERSION || (response[1] & 0xff) != 0x81) {
				throw new IOException("not a PCP MAP response");
			}
			if ((response[3] & 0xff) != 0) {
				throw new IOException("PCP failed with result " + (response[3] & 0xff));
			}
			for (int i = 0; i < 12; i++) {
				if (response[24 + i] != nonce[i]) {
					throw new IOException("PCP nonce mismatch");
				}
			}
			if ((response[36] & 0xff) != PCP_UDP || ((response[40] & 0xff) << 8 | (response[41] & 0xff)) != localPort) {
				throw new IOException("PCP response does not match the request");
			}
			int returnedPort = (response[42] & 0xff) << 8 | (response[43] & 0xff);
			if (returnedPort == 0) {
				throw new IOException("PCP returned port 0");
			}
			Inet4Address returnedIp = ipv4FromMapped(response, 44);
			long lifetime = ((long) (response[4] & 0xff) << 24) | ((response[5] & 0xff) << 16)
					| ((response[6] & 0xff) << 8) | (response[7] & 0xff);
			return new PcpMapping(localIp, localPort, gateway, nonce,
					new InetSocketAddress(returnedIp, returnedPort), lifetime);
		}

		private static byte[] mappingRequest(Inet4Address localIp, byte[] nonce, int localPort, int externalPort,
											  Inet4Address externalIp, int lifetime) {
			ByteBuffer buffer = ByteBuffer.allocate(60);
			buffer.put((byte) PCP_VERSION);
			buffer.put((byte) PCP_OPCODE_MAP);
			buffer.putShort((short) 0);
			buffer.putInt(lifetime);
			buffer.put(mappedIpv4(localIp));
			buffer.put(nonce);
			buffer.put((byte) PCP_UDP);
			buffer.put(new byte[3]);
			buffer.putShort((short) localPort);
			buffer.putShort((short) externalPort);
			buffer.put(externalIp == null ? new byte[16] : mappedIpv4(externalIp));
			return buffer.array();
		}

		@Override
		public InetSocketAddress external() {
			return external;
		}

		@Override
		public long halfLifeMillis() {
			return halfLifeMillis;
		}

		@Override
		public void release() {
			udpSend(localIp, gateway, mappingRequest(localIp, nonce, localPort, 0, null, 0));
		}
	}

	private static final class NatPmpMapping implements Mapping {
		private final Inet4Address localIp;
		private final int localPort;
		private final Inet4Address gateway;
		private final InetSocketAddress external;
		private final long halfLifeMillis;

		private NatPmpMapping(Inet4Address localIp, int localPort, Inet4Address gateway, InetSocketAddress external,
							   long lifetimeSeconds) {
			this.localIp = localIp;
			this.localPort = localPort;
			this.gateway = gateway;
			this.external = external;
			this.halfLifeMillis = Math.max(1000, lifetimeSeconds * 500);
		}

		static NatPmpMapping create(Inet4Address localIp, int localPort, Inet4Address gateway, InetSocketAddress preferred)
				throws IOException {
			int externalPort = preferred == null ? 0 : preferred.getPort();
			byte[] mappingResponse = udpRequest(localIp, gateway, mappingRequest(localPort, externalPort, NAT_PMP_LIFETIME),
					REQUEST_TIMEOUT_MILLIS);
			if (mappingResponse.length < 16 || (mappingResponse[0] & 0xff) != 0
					|| (mappingResponse[1] & 0xff) != 0x81 || resultCode(mappingResponse, 2) != 0) {
				throw new IOException("invalid NAT-PMP mapping response");
			}
			int privatePort = (mappingResponse[8] & 0xff) << 8 | (mappingResponse[9] & 0xff);
			int returnedPort = (mappingResponse[10] & 0xff) << 8 | (mappingResponse[11] & 0xff);
			if (privatePort != localPort || returnedPort == 0) {
				throw new IOException("NAT-PMP mapping response does not match the request");
			}
			long lifetime = ((long) (mappingResponse[12] & 0xff) << 24) | ((mappingResponse[13] & 0xff) << 16)
					| ((mappingResponse[14] & 0xff) << 8) | (mappingResponse[15] & 0xff);
			byte[] addressResponse = udpRequest(localIp, gateway, new byte[] {0, 0}, REQUEST_TIMEOUT_MILLIS);
			if (addressResponse.length < 12 || (addressResponse[0] & 0xff) != 0
					|| (addressResponse[1] & 0xff) != 0x80 || resultCode(addressResponse, 2) != 0) {
				throw new IOException("invalid NAT-PMP external address response");
			}
			byte[] ip = {addressResponse[8], addressResponse[9], addressResponse[10], addressResponse[11]};
			try {
				InetAddress canonical = LocalNetwork.canonical(InetAddress.getByAddress(ip));
				if (!(canonical instanceof Inet4Address) || canonical.isAnyLocalAddress()) {
					throw new IOException("invalid NAT-PMP external address");
				}
				return new NatPmpMapping(localIp, localPort, gateway,
						new InetSocketAddress(canonical, returnedPort), lifetime);
			}
			catch (UnknownHostException e) {
				throw new IOException("invalid NAT-PMP external address", e);
			}
		}

		private static int resultCode(byte[] response, int offset) {
			return (response[offset] & 0xff) << 8 | (response[offset + 1] & 0xff);
		}

		private static byte[] mappingRequest(int localPort, int externalPort, int lifetime) {
			ByteBuffer buffer = ByteBuffer.allocate(12);
			buffer.put((byte) 0);
			buffer.put((byte) 1);
			buffer.putShort((short) 0);
			buffer.putShort((short) localPort);
			buffer.putShort((short) externalPort);
			buffer.putInt(lifetime);
			return buffer.array();
		}

		@Override
		public InetSocketAddress external() {
			return external;
		}

		@Override
		public long halfLifeMillis() {
			return halfLifeMillis;
		}

		@Override
		public void release() {
			udpSend(localIp, gateway, mappingRequest(localPort, 0, 0));
		}
	}

	private static final class UpnpMapping implements Mapping {
		private final UpnpGateway gateway;
		private final InetSocketAddress external;
		private final int externalPort;

		private UpnpMapping(UpnpGateway gateway, InetSocketAddress external, int externalPort) {
			this.gateway = gateway;
			this.external = external;
			this.externalPort = externalPort;
		}

		static UpnpMapping create(Inet4Address localIp, int localPort, InetSocketAddress preferred) throws IOException {
			UpnpGateway gateway = UpnpGateway.discover(localIp);
			if (gateway == null) {
				throw new IOException("no UPnP gateway");
			}
			Inet4Address externalIp = gateway.externalAddress();
			int preferredPort = preferred == null ? 0 : preferred.getPort();
			if (preferredPort > 0 && localPort > 0) {
				try {
					gateway.addPortMapping(localPort, preferredPort);
					return new UpnpMapping(gateway, new InetSocketAddress(externalIp, preferredPort), preferredPort);
				}
				catch (IOException e) {
					LOG.log(Level.FINE, "UPnP preferred port failed, trying any port", e);
				}
			}
			int externalPort = gateway.addAnyPortMapping(localPort);
			if (externalPort <= 0) {
				throw new IOException("UPnP returned port 0");
			}
			return new UpnpMapping(gateway, new InetSocketAddress(externalIp, externalPort), externalPort);
		}

		@Override
		public InetSocketAddress external() {
			return external;
		}

		@Override
		public long halfLifeMillis() {
			return UPNP_HALF_LIFETIME_MILLIS;
		}

		@Override
		public void release() {
			try {
				gateway.deletePortMapping(externalPort);
			}
			catch (IOException e) {
				LOG.log(Level.FINE, "UPnP release failed", e);
			}
		}
	}

	static final class UpnpGateway {
		private final URI controlUrl;
		private final String serviceType;
		private final Inet4Address localIp;

		private UpnpGateway(URI controlUrl, String serviceType, Inet4Address localIp) {
			this.controlUrl = controlUrl;
			this.serviceType = serviceType;
			this.localIp = localIp;
		}

		static UpnpGateway discover(Inet4Address localIp) throws IOException {
			byte[] search = ("M-SEARCH * HTTP/1.1\r\n"
					+ "HOST: 239.255.255.250:1900\r\n"
					+ "MAN: \"ssdp:discover\"\r\n"
					+ "MX: 1\r\n"
					+ "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n")
					.getBytes(StandardCharsets.US_ASCII);
			long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(UPNP_SEARCH_TIMEOUT_MILLIS);
			Set<String> seen = new LinkedHashSet<>();
			try (DatagramSocket socket = new DatagramSocket(new InetSocketAddress(localIp, 0))) {
				socket.send(new DatagramPacket(search, search.length,
						new InetSocketAddress(InetAddress.getByName("239.255.255.250"), 1900)));
				byte[] buffer = new byte[4096];
				while (true) {
					long remaining = deadline - System.nanoTime();
					if (remaining <= 0) {
						break;
					}
					socket.setSoTimeout((int) Math.min(Integer.MAX_VALUE, TimeUnit.NANOSECONDS.toMillis(remaining)));
					DatagramPacket response = new DatagramPacket(buffer, buffer.length);
					try {
						socket.receive(response);
					}
					catch (SocketTimeoutException e) {
						break;
					}
					String text = new String(response.getData(), response.getOffset(), response.getLength(),
							StandardCharsets.US_ASCII);
					String location = header(text, "LOCATION");
					if (location == null || !seen.add(location)) {
						continue;
					}
					try {
						UpnpGateway gateway = fromDescription(URI.create(location), localIp);
						if (gateway != null) {
							return gateway;
						}
					}
					catch (IllegalArgumentException | IOException e) {
						LOG.log(Level.FINE, "unusable UPnP location " + location, e);
					}
				}
			}
			return null;
		}

		static UpnpGateway fromDescription(URI location, Inet4Address localIp) throws IOException {
			String body = httpGet(location);
			Document document = parseXml(body);
			if (document == null) {
				return null;
			}
			Set<String> types = new LinkedHashSet<>();
			types.add("urn:schemas-upnp-org:service:WANIPConnection:");
			types.add("urn:schemas-upnp-org:service:WANPPPConnection:");
			Element service = findService(document.getDocumentElement(), types);
			if (service == null) {
				return null;
			}
			String serviceType = childText(service, "serviceType");
			String control = childText(service, "controlURL");
			if (serviceType == null || control == null || control.isEmpty()) {
				return null;
			}
			URI controlUrl = location.resolve(control);
			if (controlUrl.getScheme() == null || controlUrl.getHost() == null) {
				throw new IOException("invalid UPnP control URL " + controlUrl);
			}
			return new UpnpGateway(controlUrl, serviceType, localIp);
		}

		Inet4Address externalAddress() throws IOException {
			String value = soap("GetExternalIPAddress", new LinkedHashMap<>(), "NewExternalIPAddress");
			if (value == null) {
				throw new IOException("UPnP returned no external address");
			}
			try {
				InetAddress address = LocalNetwork.canonical(InetAddress.getByName(value.trim()));
				if (!(address instanceof Inet4Address) || address.isAnyLocalAddress()) {
					throw new IOException("UPnP gateway has no IPv4 external address");
				}
				return (Inet4Address) address;
			}
			catch (UnknownHostException e) {
				throw new IOException("invalid UPnP external address " + value, e);
			}
		}

		void addPortMapping(int localPort, int externalPort) throws IOException {
			soap("AddPortMapping", mappingArguments(localPort, externalPort), null);
		}

		int addAnyPortMapping(int localPort) throws IOException {
			for (int i = 0; i < 20; i++) {
				int candidate = 49152 + ThreadLocalRandom.current().nextInt(16384);
				try {
					String value = soap("AddAnyPortMapping", mappingArguments(localPort, candidate), "NewReservedPort");
					if (value != null) {
						return Integer.parseInt(value.trim());
					}
				}
				catch (IOException | NumberFormatException e) {
					LOG.log(Level.FINE, "UPnP AddAnyPortMapping failed", e);
				}
				try {
					soap("AddPortMapping", mappingArguments(localPort, candidate), null);
					return candidate;
				}
				catch (IOException e) {
					LOG.log(Level.FINE, "UPnP AddPortMapping failed", e);
				}
			}
			return 0;
		}

		void deletePortMapping(int externalPort) throws IOException {
			Map<String, String> args = new LinkedHashMap<>();
			args.put("NewRemoteHost", "");
			args.put("NewExternalPort", Integer.toString(externalPort));
			args.put("NewProtocol", "UDP");
			soap("DeletePortMapping", args, null);
		}

		private Map<String, String> mappingArguments(int localPort, int externalPort) throws IOException {
			Map<String, String> args = new LinkedHashMap<>();
			args.put("NewRemoteHost", "");
			args.put("NewExternalPort", Integer.toString(externalPort));
			args.put("NewProtocol", "UDP");
			args.put("NewInternalPort", Integer.toString(localPort));
			args.put("NewInternalClient", localIp.getHostAddress());
			args.put("NewEnabled", "1");
			args.put("NewPortMappingDescription", UPNP_DESCRIPTION);
			args.put("NewLeaseDuration", Integer.toString(UPNP_LEASE));
			return args;
		}

		private String soap(String action, Map<String, String> args, String expectedElement) throws IOException {
			StringBuilder xml = new StringBuilder();
			xml.append("<?xml version=\"1.0\"?>\n");
			xml.append("<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" ")
					.append("s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>")
					.append("<u:").append(action).append(" xmlns:u=\"").append(escape(serviceType)).append("\">");
			for (Map.Entry<String, String> argument : args.entrySet()) {
				xml.append("<").append(argument.getKey()).append(">")
						.append(escape(argument.getValue())).append("</")
						.append(argument.getKey()).append(">");
			}
			xml.append("</u:").append(action).append("></s:Body></s:Envelope>");
			Request request = new Request.Builder()
					.url(controlUrl.toString())
					.header("Content-Type", "text/xml; charset=\"utf-8\"")
					.header("SOAPAction", "\"" + serviceType + "#" + action + "\"")
					.post(RequestBody.create(okhttp3.MediaType.parse("text/xml; charset=utf-8"), xml.toString()))
					.build();
			try (Response response = HTTP.newCall(request).execute()) {
				String body = response.body() == null ? "" : response.body().string();
				if (!response.isSuccessful()) {
					throw new IOException("UPnP " + action + " failed with HTTP " + response.code() + ": " + snippet(body));
				}
				if (body.trim().isEmpty()) {
					if (expectedElement != null) {
						throw new IOException("UPnP " + action + " returned an empty response");
					}
					return null;
				}
				Document document = parseXml(body);
				if (document == null) {
					throw new IOException("UPnP " + action + " returned invalid XML");
				}
				Element fault = findElement(document.getDocumentElement(), "Fault");
				if (fault != null) {
					String code = textOf(findElement(fault, "errorCode"));
					String description = textOf(findElement(fault, "errorDescription"));
					throw new IOException("UPnP " + action + " fault " + code + ": " + description);
				}
				if (expectedElement == null) {
					return null;
				}
				Element result = findElement(document.getDocumentElement(), expectedElement);
				if (result == null) {
					throw new IOException("UPnP " + action + " did not return " + expectedElement);
				}
				return textOf(result);
			}
		}
	}

	private static String httpGet(URI location) throws IOException {
		Request request = new Request.Builder().url(location.toString()).get().build();
		try (Response response = HTTP.newCall(request).execute()) {
			String body = response.body() == null ? "" : response.body().string();
			if (!response.isSuccessful()) {
				throw new IOException("UPnP description request failed with HTTP " + response.code());
			}
			return body;
		}
	}

	private static String snippet(String body) {
		String text = body == null ? "" : body.trim();
		return text.length() <= 200 ? text : text.substring(0, 200) + "...";
	}

	private static String header(String message, String name) {
		String prefix = name + ":";
		for (String line : message.split("\\r?\\n")) {
			if (line.regionMatches(true, 0, prefix, 0, prefix.length())) {
				return line.substring(prefix.length()).trim();
			}
		}
		return null;
	}

	private static Element findService(Element root, Set<String> prefixes) {
		if (root == null) {
			return null;
		}
		for (Node node = root.getFirstChild(); node != null; node = node.getNextSibling()) {
			if (!(node instanceof Element)) {
				continue;
			}
			Element element = (Element) node;
			if ("service".equals(localName(element))) {
				String type = childText(element, "serviceType");
				if (type != null) {
					for (String prefix : prefixes) {
						if (type.startsWith(prefix)) {
							return element;
						}
					}
				}
			}
			Element found = findService(element, prefixes);
			if (found != null) {
				return found;
			}
		}
		return null;
	}

	private static Element findElement(Node node, String name) {
		if (node == null) {
			return null;
		}
		for (Node child = node.getFirstChild(); child != null; child = child.getNextSibling()) {
			if (!(child instanceof Element)) {
				continue;
			}
			if (name.equals(localName(child))) {
				return (Element) child;
			}
			Element found = findElement(child, name);
			if (found != null) {
				return found;
			}
		}
		return null;
	}

	private static String childText(Element parent, String name) {
		for (Node node = parent.getFirstChild(); node != null; node = node.getNextSibling()) {
			if (node instanceof Element && name.equals(localName(node))) {
				return textOf(node);
			}
		}
		return null;
	}

	private static String textOf(Node node) {
		if (node == null) {
			return null;
		}
		String text = node.getTextContent();
		return text == null ? null : text.trim();
	}

	private static String localName(Node node) {
		String name = node.getLocalName();
		if (name != null) {
			return name;
		}
		String nodeName = node.getNodeName();
		int colon = nodeName.indexOf(':');
		return colon >= 0 ? nodeName.substring(colon + 1) : nodeName;
	}

	private static Document parseXml(String text) throws IOException {
		try {
			DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
			factory.setNamespaceAware(true);
			try {
				factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
			}
			catch (ParserConfigurationException ignored) {
				// Android's XML parser may not know this feature.
			}
			try {
				factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
				factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
			}
			catch (ParserConfigurationException ignored) {
				// Best effort on Android.
			}
			factory.setExpandEntityReferences(false);
			DocumentBuilder builder = factory.newDocumentBuilder();
			return builder.parse(new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8)));
		}
		catch (ParserConfigurationException | SAXException e) {
			throw new IOException("invalid UPnP XML", e);
		}
	}

	private static String escape(String value) {
		if (value == null) {
			return "";
		}
		return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
				.replace("\"", "&quot;").replace("'", "&apos;");
	}
}
