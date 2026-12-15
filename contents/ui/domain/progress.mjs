// The phases of one scan pipeline. The report arrives before the tracker and
// triage passes finish, so triagePending is true while the tracker is still
// running; the tracker must win there.

export function phaseOf(scanning, trackerBusy, triagePending) {
    if (scanning) {
        return "scan";
    }
    if (trackerBusy) {
        return "tracker";
    }
    if (triagePending) {
        return "triage";
    }
    return "";
}

export function stepOf(phase) {
    switch (phase) {
    case "scan":
        return 1;
    case "tracker":
        return 2;
    case "triage":
        return 3;
    default:
        return 0;
    }
}
