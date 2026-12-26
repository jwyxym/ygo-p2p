package tech.kwik.core.util;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.List;

/**
 * Java 8 compatible equivalents of the immutable list factory methods introduced in Java 9.
 */
public final class Lists {

	private Lists() {
	}

	@SafeVarargs
	public static <T> List<T> of(T... items) {
		return Collections.unmodifiableList(Arrays.asList(items));
	}

	public static <T> List<T> copyOf(Collection<? extends T> items) {
		return Collections.unmodifiableList(new ArrayList<>(items));
	}
}
