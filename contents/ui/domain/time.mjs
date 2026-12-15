// Scan timestamp helpers. The caller supplies `now` so tests are deterministic.

export function scanAge(scannedAtMs, nowMs) {
    if (!scannedAtMs || !nowMs) {
        return -1;
    }
    return Math.max(0, (nowMs - scannedAtMs) / 1000);
}

/**
 * Seconds since an epoch-second timestamp, or -1 when the timestamp is
 * missing or in the future.
 */
export function elapsedSeconds(startedAtEpoch, nowMs) {
    const started = Number(startedAtEpoch);
    const now = Number(nowMs);
    if (!isFinite(started) || started <= 0 || !isFinite(now)) {
        return -1;
    }
    const seconds = now / 1000 - started;
    return seconds < 0 ? -1 : seconds;
}

/**
 * Estimated seconds left for a counted phase. A phase needs a few seconds of
 * history and at least one completed item before the rate is meaningful.
 */
export function remainingSeconds(done, total, startedAtEpoch, nowMs) {
    const count = Number(total);
    const finished = Number(done);
    const elapsed = elapsedSeconds(startedAtEpoch, nowMs);
    if (!isFinite(count) || !isFinite(finished) || count <= 0
            || finished <= 0 || finished >= count || elapsed < 5) {
        return -1;
    }
    return elapsed * (count - finished) / finished;
}

export function relativeToken(ageSeconds) {
    if (ageSeconds < 0) {
        return { key: "", value: 0 };
    }
    if (ageSeconds < 60) {
        return { key: "just-now", value: 0 };
    }
    if (ageSeconds < 3600) {
        return { key: "minutes", value: Math.floor(ageSeconds / 60) };
    }
    if (ageSeconds < 86400) {
        return { key: "hours", value: Math.floor(ageSeconds / 3600) };
    }
    return { key: "days", value: Math.floor(ageSeconds / 86400) };
}
