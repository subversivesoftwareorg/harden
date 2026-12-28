import Foundation
import Testing
@testable import Harden

@Suite("Security Check Model Tests")
struct SecurityCheckTests {

    @Test("Check severity ordering")
    func severityOrdering() {
        #expect(CheckSeverity.critical < CheckSeverity.high)
        #expect(CheckSeverity.high < CheckSeverity.medium)
        #expect(CheckSeverity.medium < CheckSeverity.low)
        #expect(CheckSeverity.low < CheckSeverity.info)
    }

    @Test("Check severity weights")
    func severityWeights() {
        #expect(CheckSeverity.critical.weight == 25)
        #expect(CheckSeverity.high.weight == 15)
        #expect(CheckSeverity.medium.weight == 10)
        #expect(CheckSeverity.low.weight == 5)
        #expect(CheckSeverity.info.weight == 0)
    }

    @Test("All categories have icons and colors")
    func categoryProperties() {
        for category in CheckCategory.allCases {
            #expect(!category.icon.isEmpty)
            #expect(!category.rawValue.isEmpty)
        }
    }
}

@Suite("Snooze Duration Tests")
struct SnoozeDurationTests {

    @Test("All durations have labels")
    func durationLabels() {
        for duration in SnoozeDuration.allCases {
            #expect(!duration.rawValue.isEmpty)
        }
    }
}

@Suite("STIG Mapping Tests")
struct STIGMappingTests {

    @Test("Every catalog has rules and names its macOS version")
    func catalogsNamed() {
        #expect(!STIGMapping.catalogs.isEmpty)
        for catalog in STIGMapping.catalogs {
            #expect(!catalog.rules.isEmpty, "\(catalog.name) has no rules")
            #expect(catalog.name.contains("macOS \(catalog.macOSMajor)"),
                    "\(catalog.name) should name macOS \(catalog.macOSMajor)")
        }
    }

    @Test("Each macOS version has one STIG catalog")
    func oneCatalogPerVersion() {
        let versions = STIGMapping.catalogs.map(\.macOSMajor)
        #expect(Set(versions).count == versions.count)
    }

    @Test("Every STIG catalog maps the same checks")
    func sameChecksInEveryCatalog() {
        let first = STIGMapping.catalogs[0]
        for catalog in STIGMapping.catalogs.dropFirst() {
            let keys = Set(catalog.rules.keys), expected = Set(first.rules.keys)
            #expect(keys == expected,
                    "\(catalog.name) differs from \(first.name): missing \(expected.subtracting(keys).sorted()), extra \(keys.subtracting(expected).sorted())")
        }
    }

    @Test("macOS 27 gets its own STIG catalog, and newer versions fall back to it")
    func macOS27Catalog() {
        let for27 = ComplianceCatalog.select(from: STIGMapping.catalogs, for: 27)
        #expect(for27.macOSMajor == 27)
        #expect(for27.label(runningMacOS: 27) == for27.name)

        let for28 = ComplianceCatalog.select(from: STIGMapping.catalogs, for: 28)
        #expect(for28.macOSMajor == 27)
        #expect(for28.label(runningMacOS: 28) == "\(for27.name) (closest available for macOS 28)")
    }

    @Test("All STIG references have valid fields")
    func referenceFields() {
        for catalog in STIGMapping.catalogs {
            for (checkID, refs) in catalog.rules {
                #expect(!checkID.isEmpty)
                for ref in refs {
                    #expect(ref.id.hasPrefix("APPL-\(catalog.macOSMajor)-"),
                            "STIG ID \(ref.id) in \(catalog.name) should start with APPL-\(catalog.macOSMajor)-")
                    #expect(!ref.title.isEmpty, "Title empty for \(ref.id)")
                    #expect(["CAT I", "CAT II", "CAT III"].contains(ref.severity),
                            "Invalid severity '\(ref.severity)' for \(ref.id)")
                }
            }
        }
    }

    @Test("Minimum STIG coverage")
    func minimumCoverage() {
        for catalog in STIGMapping.catalogs {
            let refs = catalog.rules.values.flatMap { $0 }
            #expect(catalog.rules.count >= 25, "Expected at least 25 checks mapped in \(catalog.name)")
            #expect(Set(refs.map(\.id)).count > 20, "Expected at least 20 unique STIG IDs in \(catalog.name)")
            #expect(refs.filter { $0.severity == "CAT I" }.count >= 4, "Expected at least 4 CAT I rules in \(catalog.name)")
        }
    }

    @Test("STIGReference is identifiable by its ID")
    func stigReferenceIdentifiable() {
        let ref = STIGReference(id: "APPL-15-005001", title: "Test", severity: "CAT I")
        #expect(ref.id == "APPL-15-005001")
    }

    @Test("SecurityCheck stigReferences defaults to empty")
    func checkDefaultStigRefs() {
        let check = SecurityCheck(
            id: "test.check", name: "Test", description: "Test check",
            category: .firewall, severity: .medium
        )
        #expect(check.stigReferences.isEmpty)
    }
}

@Suite("CIS Mapping Tests")
struct CISMappingTests {

    @Test("Every catalog has rules and names its macOS version")
    func catalogsNamed() {
        #expect(!CISMapping.catalogs.isEmpty)
        for catalog in CISMapping.catalogs {
            #expect(!catalog.rules.isEmpty, "\(catalog.name) has no rules")
            #expect(catalog.name.contains("macOS \(catalog.macOSMajor)"),
                    "\(catalog.name) should name macOS \(catalog.macOSMajor)")
        }
    }

    @Test("Each macOS version has one CIS catalog")
    func oneCatalogPerVersion() {
        let versions = CISMapping.catalogs.map(\.macOSMajor)
        #expect(Set(versions).count == versions.count)
    }

    @Test("All CIS references have valid fields")
    func referenceFields() {
        for catalog in CISMapping.catalogs {
            for (checkID, refs) in catalog.rules {
                #expect(!checkID.isEmpty)
                for ref in refs {
                    #expect(!ref.id.isEmpty, "CIS ID empty for check \(checkID) in \(catalog.name)")
                    #expect(!ref.title.isEmpty, "Title empty for CIS \(ref.id) in \(catalog.name)")
                    #expect(["L1", "L2"].contains(ref.level),
                            "Invalid level '\(ref.level)' for CIS \(ref.id) in \(catalog.name)")
                }
            }
        }
    }

    @Test("Minimum CIS coverage")
    func minimumCoverage() {
        for catalog in CISMapping.catalogs {
            #expect(catalog.rules.count >= 50, "Expected at least 50 checks mapped in \(catalog.name)")
        }
    }

    @Test("CISReference is identifiable by its ID")
    func cisReferenceIdentifiable() {
        let ref = CISReference(id: "2.2.1", title: "Test", level: "L1")
        #expect(ref.id == "2.2.1")
    }

    @Test("Applications category exists")
    func applicationsCategoryExists() {
        #expect(!CheckCategory.applications.rawValue.isEmpty)
        #expect(!CheckCategory.applications.icon.isEmpty)
    }
}

@Suite("Compliance Catalog Selection Tests")
struct ComplianceCatalogSelectionTests {

    private let catalogs = [14, 15, 26].map {
        ComplianceCatalog<String>(name: "Benchmark for macOS \($0)", macOSMajor: $0, rules: [:])
    }

    @Test("An exact match wins")
    func exactMatch() {
        #expect(ComplianceCatalog<String>.select(from: catalogs, for: 15).macOSMajor == 15)
        #expect(ComplianceCatalog<String>.select(from: catalogs, for: 26).macOSMajor == 26)
    }

    @Test("A newer macOS gets the newest older catalog")
    func newerMacOS() {
        #expect(ComplianceCatalog<String>.select(from: catalogs, for: 27).macOSMajor == 26)
    }

    @Test("An older macOS gets the oldest catalog")
    func olderMacOS() {
        #expect(ComplianceCatalog<String>.select(from: catalogs, for: 13).macOSMajor == 14)
    }

    @Test("The label notes when the catalog is for a different macOS")
    func label() {
        #expect(catalogs[2].label(runningMacOS: 26) == "Benchmark for macOS 26")
        #expect(catalogs[2].label(runningMacOS: 27) == "Benchmark for macOS 26 (closest available for macOS 27)")
    }

    @Test("Every mapped check ID is a real Harden check")
    func mappedChecksExist() {
        let checkIDs = Set(CheckGuideEntry.all.map(\.id))
        for catalog in STIGMapping.catalogs {
            for checkID in catalog.rules.keys {
                #expect(checkIDs.contains(checkID), "\(catalog.name) maps unknown check \(checkID)")
            }
        }
        for catalog in CISMapping.catalogs {
            for checkID in catalog.rules.keys {
                #expect(checkIDs.contains(checkID), "\(catalog.name) maps unknown check \(checkID)")
            }
        }
    }
}

@Suite("Command Output Parsing Tests")
struct CommandOutputParsingTests {

    @Test("launchd overrides read both the enabled/disabled and the older true/false forms")
    func launchdOverrides() {
        let output = """

        	disabled services = {
        		"com.apple.ftpd" => disabled
        		"com.openssh.sshd" => enabled
        		"com.apple.screensharing" => false
        		"com.apple.smbd" => true
        	}
        """
        let overrides = LaunchdOverrides.parse(output)
        #expect(overrides["com.openssh.sshd"] == true)
        #expect(overrides["com.apple.ftpd"] == false)
        #expect(overrides["com.apple.screensharing"] == true)
        #expect(overrides["com.apple.smbd"] == false)
        #expect(overrides["com.apple.auditd"] == nil)
        #expect(overrides.count == 4)
    }

    @Test("Firewall global state is read from socketfilterfw output")
    func firewallGlobalState() {
        #expect(FirewallChecker.globalState(from: "Firewall is enabled. (State = 1)") == 1)
        #expect(FirewallChecker.globalState(from: "Firewall is disabled. (State = 0)") == 0)
        #expect(FirewallChecker.globalState(from: "Firewall is blocking all non-essential incoming connections. (State = 2)") == 2)
        #expect(FirewallChecker.globalState(from: "") == nil)
    }

    @Test("socketfilterfw on/off answers in current and older wording")
    func socketfilterfwOnOff() {
        #expect(FirewallChecker.onOff(from: "Firewall stealth mode is on") == true)
        #expect(FirewallChecker.onOff(from: "Firewall stealth mode is off") == false)
        #expect(FirewallChecker.onOff(from: "Stealth mode enabled") == true)
        #expect(FirewallChecker.onOff(from: "Stealth mode disabled") == false)
        #expect(FirewallChecker.onOff(from: "Log mode is on") == true)
    }

    @Test("socketfilterfw usage text is not read as an answer")
    func socketfilterfwUsage() {
        let usage = "usage: /usr/libexec/ApplicationFirewall/socketfilterfw [-h] [--getglobalstate] [--setglobalstate on | off] [--getstealthmode] [--setstealthmode on | off]"
        #expect(FirewallChecker.onOff(from: usage) == nil)
    }

    @Test("Bridge members are not reported as promiscuous interfaces")
    func promiscuousBridgeMembers() {
        let ifconfig = """
        lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
        en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
        en1: flags=8963<UP,BROADCAST,SMART,RUNNING,PROMISC,SIMPLEX,MULTICAST> mtu 1500
        	options=460<TSO4,TSO6,CHANNEL_IO>
        en2: flags=8963<UP,BROADCAST,SMART,RUNNING,PROMISC,SIMPLEX,MULTICAST> mtu 1500
        en5: flags=8963<UP,BROADCAST,SMART,RUNNING,PROMISC,SIMPLEX,MULTICAST> mtu 1500
        bridge0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
        	member: en1 flags=3<LEARNING,DISCOVER>
        	member: en2 flags=3<LEARNING,DISCOVER>
        """
        let result = NetworkChecker.promiscuousInterfaces(in: ifconfig)
        #expect(result.bridged == ["en1", "en2"])
        #expect(result.unexplained == ["en5"])
    }
}

@Suite("macOS Version Tests")
struct MacOSVersionTests {

    private func date(_ year: Int, _ month: Int, _ day: Int) -> Date {
        Calendar(identifier: .gregorian).date(from: DateComponents(year: year, month: month, day: day, hour: 12))!
    }

    @Test("Current macOS follows the year, switching over on October 1")
    func currentMajor() {
        #expect(SystemChecker.currentMacOSMajor(on: date(2026, 6, 15)) == 26)
        #expect(SystemChecker.currentMacOSMajor(on: date(2026, 9, 30)) == 26)
        #expect(SystemChecker.currentMacOSMajor(on: date(2026, 10, 1)) == 27)
        #expect(SystemChecker.currentMacOSMajor(on: date(2026, 12, 2)) == 27)
        #expect(SystemChecker.currentMacOSMajor(on: date(2027, 3, 1)) == 27)
    }

    @Test("Releases behind counts across the jump from 15 to 26")
    func releasesBehind() {
        #expect(SystemChecker.releasesBehind(27, current: 27) == 0)
        #expect(SystemChecker.releasesBehind(26, current: 27) == 1)
        #expect(SystemChecker.releasesBehind(15, current: 27) == 2)
        #expect(SystemChecker.releasesBehind(14, current: 27) == 3)
        #expect(SystemChecker.releasesBehind(15, current: 26) == 1)
        #expect(SystemChecker.releasesBehind(14, current: 26) == 2)
        #expect(SystemChecker.releasesBehind(28, current: 27) == -1)
    }
}
