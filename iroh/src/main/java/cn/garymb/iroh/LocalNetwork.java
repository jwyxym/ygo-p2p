package cn.garymb.iroh;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.Collections;
import java.util.Enumeration;

/**
 * The local IPv4 address and default gateway that port mapping needs. On Android and Linux these come from
 * {@code /proc/net/route}; other systems fall back to an arbitrary non-loopback IPv4 address and can still use UPnP.
 */
final class LocalNetwork {

	static final class Route {
		final Inet4Address local;
		final Inet4Address gateway;
		final String interfaceName;

		private Route(Inet4Address local, Inet4Address gateway, String interfaceName) {
			this.local = local;
			this.gateway = gateway;
			this.interfaceName = interfaceName;
		}
	}

	private LocalNetwork() {
	}

	/** The IPv4 address and gateway of the lowest-metric default route, or null when they cannot be determined. */
	static Route defaultRoute() {
		File routeFile = new File("/proc/net/route");
		try {
			if (!routeFile.isFile()) {
				return null;
			}
		}
		catch (SecurityException e) {
			return null;
		}
		int bestMetric = Integer.MAX_VALUE;
		String bestInterface = null;
		Inet4Address bestGateway = null;
		try (BufferedReader reader = new BufferedReader(new FileReader(routeFile))) {
			String line = reader.readLine();
			while ((line = reader.readLine()) != null) {
				String[] columns = line.trim().split("\\s+");
				if (columns.length < 8 || !"00000000".equals(columns[1]) || !"00000000".equals(columns[7])) {
					continue;
				}
				int flags;
				int metric;
				long gateway;
				try {
					flags = Integer.parseInt(columns[3], 16);
					metric = Integer.parseInt(columns[6]);
					gateway = Long.parseLong(columns[2], 16);
				}
				catch (NumberFormatException e) {
					continue;
				}
				// RTF_UP; a default route without a gateway is reachable directly and is not useful for mapping.
				if ((flags & 0x1) == 0 || gateway == 0 || metric >= bestMetric) {
					continue;
				}
				bestMetric = metric;
				bestInterface = columns[0];
				bestGateway = ipv4FromLinuxOrder(gateway);
			}
		}
		catch (IOException | SecurityException e) {
			return null;
		}
		if (bestInterface == null || bestGateway == null) {
			return null;
		}
		Inet4Address local = addressOnInterface(bestInterface);
		if (local == null) {
			local = firstIpv4();
		}
		return local == null ? null : new Route(local, bestGateway, bestInterface);
	}

	/**
	 * The address to advertise through a port mapping for a socket bound to {@code bound}. Returns the bound IPv4
	 * address itself when it is specific, or the address of the default-route interface when it is a wildcard.
	 */
	static Inet4Address localFor(InetSocketAddress bound) {
		InetAddress address = canonical(bound.getAddress());
		if (address instanceof Inet4Address && !address.isAnyLocalAddress()) {
			return address.isLoopbackAddress() || address.isLinkLocalAddress() ? null : (Inet4Address) address;
		}
		if (!address.isAnyLocalAddress()) {
			// A specific IPv6 address cannot source IPv4 port mapping packets.
			return null;
		}
		Route route = defaultRoute();
		if (route != null) {
			return route.local;
		}
		Inet4Address local = firstIpv4();
		return local != null && !local.isLoopbackAddress() ? local : null;
	}

	/** The gateway to use for a socket bound to {@code bound}; null if it is not on the default-route interface. */
	static Inet4Address gatewayFor(InetSocketAddress bound) {
		Route route = defaultRoute();
		if (route == null) {
			return null;
		}
		InetAddress address = canonical(bound.getAddress());
		if (address.isAnyLocalAddress()) {
			return route.gateway;
		}
		if (!(address instanceof Inet4Address) || !address.equals(route.local)) {
			return null;
		}
		return route.gateway;
	}

	static Inet4Address firstIpv4() {
		try {
			Enumeration<NetworkInterface> interfaces = NetworkInterface.getNetworkInterfaces();
			for (NetworkInterface networkInterface : Collections.list(interfaces)) {
				if (!networkInterface.isUp() || networkInterface.isLoopback()) {
					continue;
				}
				for (InetAddress address : Collections.list(networkInterface.getInetAddresses())) {
					InetAddress canonical = canonical(address);
					if (canonical instanceof Inet4Address && !canonical.isLoopbackAddress() && !canonical.isLinkLocalAddress()) {
						return (Inet4Address) canonical;
					}
				}
			}
		}
		catch (SocketException | SecurityException e) {
			// No network interfaces.
		}
		return null;
	}

	private static Inet4Address addressOnInterface(String name) {
		try {
			NetworkInterface networkInterface = NetworkInterface.getByName(name);
			if (networkInterface == null) {
				return null;
			}
			for (InetAddress address : Collections.list(networkInterface.getInetAddresses())) {
				InetAddress canonical = canonical(address);
				if (canonical instanceof Inet4Address && !canonical.isLoopbackAddress() && !canonical.isLinkLocalAddress()) {
					return (Inet4Address) canonical;
				}
			}
		}
		catch (SocketException | SecurityException e) {
			// Interface disappeared.
		}
		return null;
	}

	/** /proc/net/route stores the gateway in the host byte order of the little-endian device. */
	private static Inet4Address ipv4FromLinuxOrder(long value) {
		byte[] bytes = {
				(byte) (value & 0xff),
				(byte) ((value >> 8) & 0xff),
				(byte) ((value >> 16) & 0xff),
				(byte) ((value >> 24) & 0xff)
		};
		try {
			return (Inet4Address) InetAddress.getByAddress(bytes);
		}
		catch (UnknownHostException e) {
			throw new IllegalStateException(e);
		}
	}

	/** Reduces IPv4-mapped IPv6 addresses to IPv4, matching Rust's {@code Ipv6Addr::to_canonical}. */
	static InetAddress canonical(InetAddress address) {
		byte[] bytes = address.getAddress();
		if (bytes.length == 16) {
			boolean mapped = true;
			for (int i = 0; i < 10; i++) {
				if (bytes[i] != 0) {
					mapped = false;
					break;
				}
			}
			if (mapped && (bytes[10] & 0xff) == 0xff && (bytes[11] & 0xff) == 0xff) {
				try {
					return InetAddress.getByAddress(Arrays.copyOfRange(bytes, 12, 16));
				}
				catch (UnknownHostException e) {
					throw new IllegalStateException(e);
				}
			}
		}
		return address;
	}

	static InetSocketAddress canonical(InetSocketAddress address) {
		InetAddress canonical = canonical(address.getAddress());
		return canonical == address.getAddress() ? address
				: new InetSocketAddress(canonical, address.getPort());
	}
}
