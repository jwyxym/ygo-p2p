package cn.garymb.iroh;

import tech.kwik.core.socket.SharedEndpoint;

import javax.net.ssl.X509TrustManager;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * The best-effort direct address discovery iroh runs beside the relay connection: QUIC Address Discovery through
 * each relay's QUIC port and a UDP port mapping on the default gateway. Neither is required to use the endpoint;
 * their results simply make direct paths discoverable, and the relay remains the fallback.
 */
final class DirectAddressDiscovery implements AutoCloseable {

	private static final Logger LOG = Logger.getLogger(DirectAddressDiscovery.class.getName());
	private static final long PORT_MAPPING_RETRY_MILLIS = 20_000;
	private static final long QAD_ROUND_MILLIS = 20_000;

	private final Endpoint endpoint;
	private final SharedEndpoint sharedEndpoint;
	private final X509TrustManager trustManager;
	private final List<URI> relayUrls;
	private final ScheduledExecutorService scheduler;
	private final ExecutorService workers;
	private final Object mapLock = new Object();
	private final InetSocketAddress boundAddress;
	private final int localPort;
	private final int configuredPort;
	private final boolean allowIpv4;
	private final boolean allowIpv6;
	private final boolean portMappingPossible;

	private volatile boolean closed;
	private volatile Map<URI, InetSocketAddress> qadV4 = Collections.emptyMap();
	private volatile Map<URI, InetSocketAddress> qadV6 = Collections.emptyMap();
	private volatile InetSocketAddress portMapped;
	private PortMapper.Mapping currentMapping;

	DirectAddressDiscovery(Endpoint endpoint, SharedEndpoint sharedEndpoint, X509TrustManager trustManager,
						   List<URI> relayUrls, InetAddress localAddress, int localPort, int configuredPort) {
		this.endpoint = endpoint;
		this.sharedEndpoint = sharedEndpoint;
		this.trustManager = trustManager;
		this.relayUrls = new ArrayList<>(relayUrls);
		this.localPort = localPort;
		this.configuredPort = configuredPort;
		InetAddress canonical = LocalNetwork.canonical(localAddress);
		boolean loopback = canonical.isLoopbackAddress();
		// A socket bound to the IPv6 wildcard is normally dual-stack and can reach both families. iroh probes both;
		// restricting it to the literal bind family would lose IPv4 discovery on Android and desktop Java.
		this.allowIpv4 = !loopback && (!(canonical instanceof Inet6Address) || canonical.isAnyLocalAddress());
		this.allowIpv6 = !loopback && canonical instanceof Inet6Address;
		this.boundAddress = new InetSocketAddress(localAddress, localPort);
		// A specific IPv6 socket cannot source IPv4 mapping packets. For everything else, re-read the route on
		// every attempt so a Wi-Fi or mobile-network change does not leave the mapping pinned to a stale gateway.
		this.portMappingPossible = !loopback && localPort > 0
				&& (!(canonical instanceof Inet6Address) || canonical.isAnyLocalAddress());
		// IPv4 and IPv6 probes are separate tasks so a slow family cannot delay the other; mapping gets its own
		// worker even while both QAD tasks are waiting on an unreachable relay.
		this.scheduler = Executors.newScheduledThreadPool(3, daemon("iroh-direct-discovery"));
		this.workers = Executors.newCachedThreadPool(daemon("iroh-qad-probe"));
	}

	private static ThreadFactory daemon(String name) {
		return runnable -> {
			Thread thread = new Thread(runnable, name);
			thread.setDaemon(true);
			return thread;
		};
	}

	void start() {
		if (closed) {
			return;
		}
		if (!relayUrls.isEmpty()) {
			if (allowIpv4) {
				scheduler.scheduleWithFixedDelay(() -> probeFamily(false), 0, QAD_ROUND_MILLIS, TimeUnit.MILLISECONDS);
			}
			if (allowIpv6) {
				scheduler.scheduleWithFixedDelay(() -> probeFamily(true), 0, QAD_ROUND_MILLIS, TimeUnit.MILLISECONDS);
			}
		}
		if (portMappingPossible) {
			scheduler.execute(this::mapPorts);
		}
	}

	/** Addresses discovered for the endpoint's own UDP socket, excluding local interface addresses. */
	List<InetSocketAddress> addresses() {
		List<InetSocketAddress> result = new ArrayList<>();
		InetSocketAddress mapped = portMapped;
		if (mapped != null) {
			result.add(mapped);
		}
		Map<URI, InetSocketAddress> v4 = qadV4;
		Map<URI, InetSocketAddress> v6 = qadV6;
		InetSocketAddress chosenV4 = choose(v4);
		if (chosenV4 != null) {
			result.add(chosenV4);
		}
		InetSocketAddress chosenV6 = choose(v6);
		if (chosenV6 != null) {
			result.add(chosenV6);
		}
		if (configuredPort > 0) {
			InetSocketAddress localPortVariant = qadLocalPortVariant(v4);
			if (localPortVariant != null) {
				result.add(localPortVariant);
			}
		}
		return result;
	}

	private InetSocketAddress choose(Map<URI, InetSocketAddress> addresses) {
		if (addresses.isEmpty()) {
			return null;
		}
		URI home = endpoint.homeRelay().orElse(null);
		if (home != null) {
			InetSocketAddress chosen = addresses.get(home);
			if (chosen != null) {
				return chosen;
			}
		}
		return addresses.values().iterator().next();
	}

	/**
	 * iroh adds the local port when different relays observe different external ports, a sign that the NAT maps
	 * ports per destination. This only makes sense when the endpoint was bound to a fixed local port.
	 */
	private InetSocketAddress qadLocalPortVariant(Map<URI, InetSocketAddress> addresses) {
		if (addresses.size() < 2) {
			return null;
		}
		int firstPort = -1;
		InetSocketAddress first = null;
		for (InetSocketAddress address : addresses.values()) {
			if (first == null) {
				first = address;
				firstPort = address.getPort();
			}
			else if (address.getPort() != firstPort) {
				InetAddress ip = LocalNetwork.canonical(first.getAddress());
				return new InetSocketAddress(ip, configuredPort);
			}
		}
		return null;
	}

	private void probeFamily(boolean ipv6) {
		if (closed) {
			return;
		}
		try {
			Map<URI, InetSocketAddress> next = new LinkedHashMap<>();
			List<Future<InetSocketAddress>> futures = new ArrayList<>();
			for (URI relay : relayUrls) {
				futures.add(workers.submit(() -> Qad.probe(relay, ipv6, sharedEndpoint, trustManager)));
			}
			for (int i = 0; i < relayUrls.size() && i < futures.size(); i++) {
				collect(relayUrls.get(i), futures.get(i), next);
			}
			if (closed) {
				return;
			}
			if (ipv6) {
				qadV6 = next.isEmpty() ? Collections.emptyMap() : new HashMap<>(next);
			}
			else {
				qadV4 = next.isEmpty() ? Collections.emptyMap() : new HashMap<>(next);
			}
		}
		catch (RejectedExecutionException e) {
			// Endpoint is closing.
		}
		catch (RuntimeException e) {
			LOG.log(Level.FINE, "QAD round failed", e);
		}
	}

	private void collect(URI relay, Future<InetSocketAddress> future, Map<URI, InetSocketAddress> result) {
		try {
			InetSocketAddress address = future.get(12, TimeUnit.SECONDS);
			if (address != null) {
				result.put(relay, address);
			}
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
		}
		catch (TimeoutException e) {
			future.cancel(true);
		}
		catch (Exception e) {
			LOG.log(Level.FINE, "no QAD address from " + relay, e);
		}
	}

	private void mapPorts() {
		if (closed) {
			return;
		}
		PortMapper.Mapping next;
		try {
			synchronized (mapLock) {
				if (closed) {
					return;
				}
			}
			InetSocketAddress preferred = null;
			synchronized (mapLock) {
				preferred = currentMapping == null ? null : currentMapping.external();
			}
			Inet4Address local = LocalNetwork.localFor(boundAddress);
			Inet4Address gateway = local == null ? null : LocalNetwork.gatewayFor(boundAddress);
			next = local == null ? null : PortMapper.map(local, localPort, gateway, preferred);
		}
		catch (RuntimeException e) {
			LOG.log(Level.FINE, "port mapping attempt failed", e);
			next = null;
		}
		if (closed) {
			if (next != null) {
				next.release();
			}
			return;
		}
		if (next == null) {
			synchronized (mapLock) {
				if (currentMapping == null) {
					portMapped = null;
				}
			}
			reschedule(PORT_MAPPING_RETRY_MILLIS);
			return;
		}
		synchronized (mapLock) {
			if (closed) {
				next.release();
				return;
			}
			currentMapping = next;
			portMapped = next.external();
		}
		reschedule(next.halfLifeMillis());
	}

	private void reschedule(long delayMillis) {
		if (closed) {
			return;
		}
		try {
			scheduler.schedule(this::mapPorts, Math.max(1000, delayMillis), TimeUnit.MILLISECONDS);
		}
		catch (RejectedExecutionException e) {
			// Endpoint is closing.
		}
	}

	@Override
	public void close() {
		PortMapper.Mapping release;
		synchronized (mapLock) {
			if (closed) {
				return;
			}
			closed = true;
			release = currentMapping;
			currentMapping = null;
		}
		portMapped = null;
		qadV4 = Collections.emptyMap();
		qadV6 = Collections.emptyMap();
		scheduler.shutdownNow();
		workers.shutdownNow();
		if (release != null) {
			release.release();
		}
	}
}
