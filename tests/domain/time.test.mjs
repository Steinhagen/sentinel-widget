import test from "node:test";
import assert from "node:assert/strict";
import {
    elapsedSeconds,
    relativeToken,
    remainingSeconds,
    scanAge
} from "../../contents/ui/domain/time.mjs";

test("scan age is clamped at zero and missing timestamps are -1", () => {
    assert.equal(scanAge(1000, 5000), 4);
    assert.equal(scanAge(5000, 1000), 0);
    assert.equal(scanAge(null, 1000), -1);
});

test("elapsed and remaining time for counted phases", () => {
    assert.equal(elapsedSeconds(100, 130000), 30);
    assert.equal(elapsedSeconds(0, 130000), -1);
    assert.equal(elapsedSeconds(200, 130000), -1);

    // 10 of 20 items after 20 seconds at a steady rate: 20 seconds left.
    assert.equal(remainingSeconds(10, 20, 100, 120000), 20);
    // Too early (fewer than 5 seconds) or no completed items: no estimate.
    assert.equal(remainingSeconds(1, 20, 100, 104000), -1);
    assert.equal(remainingSeconds(0, 20, 100, 120000), -1);
    assert.equal(remainingSeconds(20, 20, 100, 120000), -1);
});

test("relative boundaries", () => {
    assert.equal(relativeToken(-1).key, "");
    assert.equal(relativeToken(0).key, "just-now");
    assert.equal(relativeToken(59).key, "just-now");
    assert.equal(relativeToken(60).key, "minutes");
    assert.equal(relativeToken(60).value, 1);
    assert.equal(relativeToken(3599).key, "minutes");
    assert.equal(relativeToken(3600).key, "hours");
    assert.equal(relativeToken(86400).key, "days");
    assert.equal(relativeToken(86400 * 2).value, 2);
});
