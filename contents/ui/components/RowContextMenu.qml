import QtQuick
import QtQuick.Controls as QQC2

QQC2.Menu {
    id: root

    property var rowData: null
    property var labels: null
    property bool hiddenMode: false
    readonly property string packageName: root.rowData
        ? (root.rowData.packageLabel || root.rowData.package_attribute
            || root.rowData.package || "") : ""

    signal filterPackageRequested(string packageName)
    signal filterOriginRequested(string originName)
    signal trackerRequested(var finding)
    signal openFixRequested(string url)
    signal openMasterSourceRequested(string url)
    signal copyRequested(string text)
    signal nixpkgsSearchRequested(string packageName)
    signal ignoreRequested(var finding)
    signal restoreRequested(var finding)

    QQC2.MenuItem {
        text: root.labels ? root.labels.showAllForPackage(root.packageName) : ""
        icon.name: "view-filter"
        enabled: root.packageName.length > 0
        onTriggered: root.filterPackageRequested(root.packageName)
    }

    QQC2.MenuItem {
        text: root.labels ? root.labels.filterByOrigin() : ""
        icon.name: "view-filter"
        enabled: !!(root.rowData && root.rowData.origin && root.rowData.origin.names.length > 0)
        onTriggered: root.filterOriginRequested(root.rowData.origin.primary)
    }

    QQC2.MenuItem {
        text: root.labels ? root.labels.openTrackerText() : ""
        icon.name: "internet-services"
        enabled: !!(root.rowData && root.rowData.trackerState !== "none")
        onTriggered: root.trackerRequested(root.rowData)
    }

    QQC2.MenuItem {
        text: root.labels ? root.labels.openMasterFixText() : ""
        icon.name: "internet-services"
        enabled: !!(root.rowData && root.rowData.fix && root.rowData.fix.url)
        onTriggered: root.openFixRequested(root.rowData.fix.url)
    }

    QQC2.MenuItem {
        text: root.labels ? root.labels.openMasterSourceText() : ""
        icon.name: "document-open"
        enabled: !!(root.rowData && root.rowData.tracker && root.rowData.tracker.master_url)
        onTriggered: root.openMasterSourceRequested(root.rowData.tracker.master_url)
    }

    QQC2.MenuSeparator {}

    QQC2.MenuItem {
        text: root.labels ? root.labels.copyCveText() : ""
        icon.name: "edit-copy"
        enabled: !!(root.rowData && root.rowData.id)
        onTriggered: root.copyRequested(root.rowData.id)
    }

    QQC2.MenuItem {
        text: root.labels ? root.labels.copyPackageText() : ""
        icon.name: "edit-copy"
        enabled: root.packageName.length > 0
        onTriggered: root.copyRequested(root.packageName)
    }

    QQC2.MenuItem {
        text: root.labels ? root.labels.copyFixUrlText() : ""
        icon.name: "edit-copy"
        enabled: !!(root.rowData && root.rowData.fix && root.rowData.fix.url)
        onTriggered: root.copyRequested(root.rowData.fix.url)
    }

    QQC2.MenuItem {
        text: root.labels ? root.labels.searchNixpkgsText(root.packageName) : ""
        icon.name: "edit-find"
        enabled: root.packageName.length > 0
        onTriggered: root.nixpkgsSearchRequested(root.packageName)
    }

    QQC2.MenuSeparator {}

    QQC2.MenuItem {
        visible: !root.hiddenMode
        text: root.labels ? root.labels.ignoreFindingText() : ""
        icon.name: "view-hidden"
        enabled: !!(root.rowData && root.rowData.id && root.rowData.package)
        onTriggered: root.ignoreRequested(root.rowData)
    }

    QQC2.MenuItem {
        visible: root.hiddenMode
        text: root.labels ? root.labels.restoreFindingText() : ""
        icon.name: "view-visible"
        enabled: !!(root.rowData && root.rowData.id && root.rowData.package)
        onTriggered: root.restoreRequested(root.rowData)
    }
}
