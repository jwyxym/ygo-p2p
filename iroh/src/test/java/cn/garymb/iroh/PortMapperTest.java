package cn.garymb.iroh;

import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class PortMapperTest {

	private static final int CLIENT_PORT = 40000;

	@Test
	public void pcpMapsAndReleasesAPort() throws Exception {
		AtomicInteger requests = new AtomicInteger();
		try (DatagramSocket gateway = new DatagramSocket(new InetSocketAddress(InetAddress.getLoopbackAddress(), 5351))) {
			Thread responder = new Thread(() -> pcpResponder(gateway, requests), "pcp-test-server");
			responder.setDaemon(true);
			responder.start();
			PortMapper.Mapping mapping = PortMapper.map(InetAddress.getLoopbackAddress(), CLIENT_PORT,
					InetAddress.getLoopbackAddress(), null);
			assertTrue("no PCP mapping", mapping != null);
			assertEquals(InetAddress.getByName("203.0.113.5"), mapping.external().getAddress());
			assertEquals(45678, mapping.external().getPort());
			assertEquals(2000, mapping.halfLifeMillis());
			mapping.release();
			long deadline = System.nanoTime() + 2_000_000_000L;
			while (requests.get() < 2 && System.nanoTime() < deadline) {
				Thread.sleep(10);
			}
			assertTrue("release request was not sent", requests.get() >= 2);
		}
	}

	private static void pcpResponder(DatagramSocket socket, AtomicInteger requests) {
		byte[] buffer = new byte[256];
		while (!socket.isClosed()) {
			try {
				DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
				socket.receive(packet);
				byte[] request = new byte[packet.getLength()];
				System.arraycopy(packet.getData(), packet.getOffset(), request, 0, request.length);
				if (request.length < 60 || (request[0] & 0xff) != 2 || (request[1] & 0xff) != 1) {
					continue;
				}
				requests.incrementAndGet();
				ByteBuffer response = ByteBuffer.allocate(60);
				response.put((byte) 2).put((byte) 0x81).putShort((short) 0).putInt(4).putInt(0).put(new byte[12]);
				response.put(request, 24, 12);
				response.put((byte) 17).put(new byte[3]).putShort((short) CLIENT_PORT).putShort((short) 45678);
				response.put(mappedIpv4("203.0.113.5"));
				byte[] bytes = response.array();
				socket.send(new DatagramPacket(bytes, bytes.length, packet.getSocketAddress()));
			}
			catch (IOException e) {
				return;
			}
		}
	}

	private static byte[] mappedIpv4(String address) throws IOException {
		byte[] result = new byte[16];
		result[10] = (byte) 0xff;
		result[11] = (byte) 0xff;
		System.arraycopy(InetAddress.getByName(address).getAddress(), 0, result, 12, 4);
		return result;
	}

	@Test
	public void natPmpIsUsedWhenPcpDoesNotAnswer() throws Exception {
		try (DatagramSocket gateway = new DatagramSocket(new InetSocketAddress(InetAddress.getLoopbackAddress(), 5351))) {
			Thread responder = new Thread(() -> natPmpResponder(gateway), "nat-pmp-test-server");
			responder.setDaemon(true);
			responder.start();
			PortMapper.Mapping mapping = PortMapper.map(InetAddress.getLoopbackAddress(), CLIENT_PORT,
					InetAddress.getLoopbackAddress(), null);
			assertTrue("no NAT-PMP mapping", mapping != null);
			assertEquals(InetAddress.getByName("203.0.113.6"), mapping.external().getAddress());
			assertEquals(45679, mapping.external().getPort());
			mapping.release();
		}
	}

	private static void natPmpResponder(DatagramSocket socket) {
		byte[] buffer = new byte[256];
		while (!socket.isClosed()) {
			try {
				DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
				socket.receive(packet);
				byte[] request = new byte[packet.getLength()];
				System.arraycopy(packet.getData(), packet.getOffset(), request, 0, request.length);
				if (request.length == 60 && (request[0] & 0xff) == 2) {
					continue; // the PCP attempt is deliberately ignored
				}
				if (request.length != 12 && request.length != 2) {
					continue;
				}
				ByteBuffer response;
				if ((request[0] & 0xff) == 0 && (request[1] & 0xff) == 1) {
					response = ByteBuffer.allocate(16);
					response.put((byte) 0).put((byte) 0x81).putShort((short) 0).putInt(0)
							.putShort((short) CLIENT_PORT).putShort((short) 45679).putInt(7200);
				}
				else if ((request[0] & 0xff) == 0 && (request[1] & 0xff) == 0) {
					response = ByteBuffer.allocate(12);
					response.put((byte) 0).put((byte) 0x80).putShort((short) 0).putInt(0);
					response.put(InetAddress.getByName("203.0.113.6").getAddress());
				}
				else {
					continue;
				}
				byte[] bytes = response.array();
				socket.send(new DatagramPacket(bytes, bytes.length, packet.getSocketAddress()));
			}
			catch (IOException e) {
				return;
			}
		}
	}

	@Test
	public void upnpDescriptionAndSoapActionsWork() throws Exception {
		AtomicReference<String> soapAction = new AtomicReference<>();
		AtomicInteger requests = new AtomicInteger();
		try (ServerSocket listener = new ServerSocket(0, 20, InetAddress.getLoopbackAddress())) {
			Thread server = new Thread(() -> upnpServer(listener, requests, soapAction), "upnp-test-server");
			server.setDaemon(true);
			server.start();
			Inet4Address localIp = (Inet4Address) InetAddress.getByName("127.0.0.1");
			URI location = new URI("http://127.0.0.1:" + listener.getLocalPort() + "/description.xml");
			PortMapper.UpnpGateway gateway = PortMapper.UpnpGateway.fromDescription(location, localIp);
			assertTrue("no UPnP service", gateway != null);
			assertEquals(InetAddress.getByName("203.0.113.7"), gateway.externalAddress());
			assertEquals(50001, gateway.addAnyPortMapping(40001));
			assertTrue("SOAPAction was not sent", soapAction.get() != null);
			gateway.deletePortMapping(50001);
			assertTrue("UPnP server was not called", requests.get() >= 4);
		}
	}

	private static void upnpServer(ServerSocket listener, AtomicInteger requests, AtomicReference<String> soapAction) {
		while (!listener.isClosed()) {
			try (Socket socket = listener.accept()) {
				socket.setSoTimeout(3000);
				InputStream in = socket.getInputStream();
				ByteArrayOutputStream head = new ByteArrayOutputStream();
				int matched = 0;
				while (matched < 4) {
					int b = in.read();
					if (b < 0) {
						throw new IOException("end of headers");
					}
					head.write(b);
					if ((matched == 0 || matched == 2) && b == '\r') {
						matched++;
					}
					else if ((matched == 1 || matched == 3) && b == '\n') {
						matched++;
					}
					else {
						matched = 0;
					}
				}
				String headerText = new String(head.toByteArray(), StandardCharsets.US_ASCII);
				String[] lines = headerText.split("\r\n");
				String path = lines[0].split(" ")[1];
				int contentLength = 0;
				for (String line : lines) {
					if (line.regionMatches(true, 0, "Content-Length:", 0, 15)) {
						contentLength = Integer.parseInt(line.substring(15).trim());
					}
					if (line.regionMatches(true, 0, "SOAPAction:", 0, 11)) {
						soapAction.set(line.substring(11).trim());
					}
				}
				if (contentLength > 0) {
					byte[] body = new byte[contentLength];
					int offset = 0;
					while (offset < body.length) {
						int read = in.read(body, offset, body.length - offset);
						if (read < 0) {
							throw new IOException("incomplete body");
						}
						offset += read;
					}
				}
				requests.incrementAndGet();
				String responseBody;
				boolean empty = false;
				if (path.equals("/description.xml")) {
					responseBody = "<?xml version=\"1.0\"?>"
							+ "<root><device><serviceList><service>"
							+ "<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>"
							+ "<controlURL>/control</controlURL>"
							+ "</service></serviceList></device></root>";
				}
				else {
					String action = soapAction.get() == null ? "" : soapAction.get();
					if (action.contains("GetExternalIPAddress")) {
						responseBody = envelope("GetExternalIPAddressResponse",
								"<NewExternalIPAddress>203.0.113.7</NewExternalIPAddress>");
					}
					else if (action.contains("AddAnyPortMapping")) {
						responseBody = envelope("AddAnyPortMappingResponse",
								"<NewReservedPort>50001</NewReservedPort>");
					}
					else {
						responseBody = "";
						empty = true;
					}
				}
				byte[] body = responseBody.getBytes(StandardCharsets.UTF_8);
				String response = "HTTP/1.1 200 OK\r\n"
						+ "Content-Type: text/xml; charset=utf-8\r\n"
						+ "Content-Length: " + body.length + "\r\n"
						+ "Connection: close\r\n\r\n";
				OutputStream out = socket.getOutputStream();
				out.write(response.getBytes(StandardCharsets.US_ASCII));
				if (!empty) {
					out.write(body);
				}
				out.flush();
			}
			catch (IOException e) {
				if (listener.isClosed()) {
					return;
				}
				// A client can close a request early; keep serving.
			}
		}
	}

	private static String envelope(String action, String content) {
		return "<?xml version=\"1.0\"?>"
				+ "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
				+ "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>"
				+ "<u:" + action + " xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">"
				+ content
				+ "</u:" + action + "></s:Body></s:Envelope>";
	}
}
