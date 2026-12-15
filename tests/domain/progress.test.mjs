import test from "node:test";
import assert from "node:assert/strict";
import { phaseOf, stepOf } from "../../contents/ui/domain/progress.mjs";

test("the running process has three phases", () => {
    assert.equal(phaseOf(true, false, false), "scan");
    assert.equal(phaseOf(false, true, false), "tracker");
    assert.equal(phaseOf(false, false, true), "triage");
    assert.equal(phaseOf(false, false, false), "");
    assert.equal(stepOf("scan"), 1);
    assert.equal(stepOf("tracker"), 2);
    assert.equal(stepOf("triage"), 3);
});

test("the tracker wins over triagePending while both are active", () => {
    // A new report is written before the tracker pass finishes, so both flags
    // are true during that phase. It is still the tracker phase.
    assert.equal(phaseOf(false, true, true), "tracker");
    // A running scan owns the header even if an older pending report exists.
    assert.equal(phaseOf(true, true, true), "scan");
});
