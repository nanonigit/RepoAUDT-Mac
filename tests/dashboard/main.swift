import Foundation

let a = String(repeating: "a", count: 40)
let b = String(repeating: "b", count: 40)
let states = [
    AuditPresentation.state(a,a,nil,false,false),
    AuditPresentation.state(a,b,nil,false,false),
    AuditPresentation.state(a,b,"failed",false,false),
    AuditPresentation.state(a,b,"running",false,false),
    AuditPresentation.state(a,a,nil,false,true),
    AuditPresentation.state(a,"",nil,false,false)
]
precondition(states == ["fresh","pending","failed","running","partial","pending"])
print("fresh", states.joined(separator:","))
let now = Date()
let samples = [40,8,2,0].map { index in
    (Calendar.current.date(byAdding:.day,value:-index,to:now)!, Array(repeating:index,count:4))
}
let bases = [0,1,7,30].map { AuditPresentation.baseline(samples,comparison:$0,now:now)!.first! }
precondition(bases == [2,2,8,40])
precondition(AuditPresentation.baseline([(now,[])],comparison:0,now:now) == nil)
print("delta",bases)
let order = ["flow","priority_donut","recent_activity"]
let visible = AuditPresentation.visible(order,hidden:"priority_donut")
precondition(visible == ["flow","recent_activity"])
precondition(AuditPresentation.visible(order,hidden:"") == order)
print("filters",visible.joined(separator:","))

let hourly = (1...1000).map { (now.addingTimeInterval(-3600 * Double($0)), $0) }
for period in [0,1,7,30] {
    let chart = AuditPresentation.trend(hourly, comparison: period, now: now, live: 0)
    let expected = period == 0 ? hourly[23].0 : Calendar.current.date(
        byAdding: period == 30 ? .month : .day, value: period == 30 ? -1 : -period, to: now)!
    precondition(chart.first?.0 == expected && chart.last?.0 == now && chart.last?.1 == 0)
    precondition(chart.count <= 98)
    print("period", period, "hours", Int(now.timeIntervalSince(expected)/3600), "points", chart.count)
}
let sparse = AuditPresentation.trend([(now.addingTimeInterval(-600), 5)], comparison: 7, now: now, live: 9)
precondition(sparse.count == 2 && sparse[0].0 == now.addingTimeInterval(-600))
let dense = hourly + [(now.addingTimeInterval(-90), 9999), (now.addingTimeInterval(1), 99999)]
let week = AuditPresentation.trend(dense, comparison: 7, now: now, live: 1)
precondition(week.map { $0.1 }.max() == 9999)
