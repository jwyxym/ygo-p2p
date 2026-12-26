package cn.garymb.iroh;

/**
 * Threads for blocking work. Android does not support Java virtual threads, so the library uses daemon platform
 * threads; the number of concurrent P2P connections is small.
 */
final class Threads {

	private Threads() {
	}

	static Thread start(String name, Runnable task) {
		Thread thread = new Thread(task, name);
		thread.setDaemon(true);
		thread.start();
		return thread;
	}
}
