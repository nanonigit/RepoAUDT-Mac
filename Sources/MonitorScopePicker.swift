import SwiftUI

struct MonitorScopePicker: View {
    @Binding var scope: MonitorScope
    let english: Bool

    var body: some View {
        Picker(english ? "Show events" : "表示する履歴", selection: $scope) {
            Text(english ? "All" : "すべて").tag(MonitorScope.all)
            Text(english ? "Commits" : "コミット").tag(MonitorScope.commits)
            Text(english ? "Re-audits" : "再監査").tag(MonitorScope.audits)
        }
        .labelsHidden()
        .pickerStyle(.segmented)
        .controlSize(.small)
        .frame(maxWidth: 320)
    }
}
