package cn.garymb.iroh;

import java.net.InetSocketAddress;
import java.net.URI;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * Where an endpoint can be reached: its relay URLs and direct UDP addresses. Like iroh's {@code EndpointAddr}.
 */
public final class EndpointAddr {

	private final EndpointId id;
	private final List<URI> relayUrls;
	private final List<InetSocketAddress> directAddresses;

	public EndpointAddr(EndpointId id, List<URI> relayUrls, List<InetSocketAddress> directAddresses) {
		this.id = id;
		this.relayUrls = Collections.unmodifiableList(new ArrayList<>(relayUrls));
		this.directAddresses = Collections.unmodifiableList(new ArrayList<>(directAddresses));
	}

	public EndpointId id() {
		return id;
	}

	public List<URI> relayUrls() {
		return relayUrls;
	}

	public List<InetSocketAddress> directAddresses() {
		return directAddresses;
	}

	public static EndpointAddr of(EndpointId id) {
		return new EndpointAddr(id, Collections.emptyList(), Collections.emptyList());
	}

	public EndpointAddr withRelay(URI relay) {
		List<URI> relays = new ArrayList<>(relayUrls);
		relays.add(relay);
		return new EndpointAddr(id, relays, directAddresses);
	}

	public EndpointAddr withDirect(InetSocketAddress address) {
		List<InetSocketAddress> addresses = new ArrayList<>(directAddresses);
		addresses.add(address);
		return new EndpointAddr(id, relayUrls, addresses);
	}

	@Override
	public boolean equals(Object o) {
		if (this == o) {
			return true;
		}
		if (!(o instanceof EndpointAddr)) {
			return false;
		}
		EndpointAddr other = (EndpointAddr) o;
		return Objects.equals(id, other.id)
				&& Objects.equals(relayUrls, other.relayUrls)
				&& Objects.equals(directAddresses, other.directAddresses);
	}

	@Override
	public int hashCode() {
		return Objects.hash(id, relayUrls, directAddresses);
	}

	@Override
	public String toString() {
		return "EndpointAddr[id=" + id + ", relayUrls=" + relayUrls + ", directAddresses=" + directAddresses + "]";
	}
}
