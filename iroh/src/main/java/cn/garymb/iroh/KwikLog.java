package cn.garymb.iroh;

import tech.kwik.core.log.BaseLogger;

import java.nio.ByteBuffer;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * kwik's log, into java.util.logging: errors (internal errors, closes with an error, idle timeouts) at WARNING.
 * Routine connection outcomes (a peer closing with an application error, a busy-wait notice) are only FINE.
 * kwik's other categories stay off.
 */
final class KwikLog extends BaseLogger {

    private static final Logger LOG = Logger.getLogger("tech.kwik");

    @Override
    protected void log(String message) {
        boolean routine = message.contains("busy wait")
                || message.contains("Peer closed the connection")
                || message.contains("Closing connection with application error");
        LOG.log(routine? Level.FINE: Level.WARNING, message);
    }

    @Override
    protected void log(String message, Throwable error) {
        LOG.log(Level.WARNING, message, error);
    }

    @Override
    protected void logWithHexDump(String message, byte[] data, int length) {
        LOG.finest(message);
    }

    @Override
    protected void logWithHexDump(String message, ByteBuffer data, int offset, int length) {
        LOG.finest(message);
    }
}
