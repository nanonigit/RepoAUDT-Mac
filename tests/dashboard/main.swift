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
