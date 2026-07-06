///|
fn impact_fixture(
  allow : Bool,
) -> (
  @moonpolicykit.PolicyEngine,
  @moonpolicykit.ObjectRef,
  @moonpolicykit.SubjectRef,
) {
  let engine = @moonpolicykit.PolicyEngine::new()
  let document = @moonpolicykit.ObjectRef::new("document", "roadmap")
  let alice = @moonpolicykit.SubjectRef::direct("user", "alice")
  ignore(
    engine.add_tuple(
      @moonpolicykit.RelationTuple::new(document, "viewer", alice),
    ),
  )
  if allow {
    ignore(
      engine.add_rule(
        @moonpolicykit.PolicyRule::direct_allow("document", "view", "viewer"),
      ),
    )
  }
  (engine, document, alice)
}

///|
test "impact analysis detects privilege expansion" {
  let (before, document, alice) = impact_fixture(false)
  let (after, _, _) = impact_fixture(true)
  let report = @moonpolicykit.analyze_policy_impact(before, after, [
    @moonpolicykit.CheckRequest::new(document, "view", alice),
  ])
  assert_eq(report.newly_allowed, 1)
  assert_true(report.has_privilege_expansion())
  assert_true(report.changes[0].after.allowed)
}

///|
test "impact analysis detects revoked permission" {
  let (before, document, alice) = impact_fixture(true)
  let (after, _, _) = impact_fixture(false)
  let report = @moonpolicykit.analyze_policy_impact(before, after, [
    @moonpolicykit.CheckRequest::new(document, "view", alice),
  ])
  assert_eq(report.newly_denied, 1)
  assert_false(report.has_privilege_expansion())
}

///|
test "impact analysis preserves request order" {
  let (before, document, alice) = impact_fixture(false)
  let (after, _, _) = impact_fixture(true)
  let edit = @moonpolicykit.CheckRequest::new(document, "edit", alice)
  let view = @moonpolicykit.CheckRequest::new(document, "view", alice)
  let report = @moonpolicykit.analyze_policy_impact(before, after, [edit, view])
  assert_eq(report.changes[0].request.permission, "edit")
  assert_eq(report.changes[1].request.permission, "view")
}

///|
test "unchanged decisions are counted" {
  let (before, document, alice) = impact_fixture(true)
  let (after, _, _) = impact_fixture(true)
  let report = @moonpolicykit.analyze_policy_impact(before, after, [
    @moonpolicykit.CheckRequest::new(document, "view", alice),
  ])
  assert_eq(report.unchanged, 1)
  assert_eq(report.newly_allowed, 0)
  assert_eq(report.newly_denied, 0)
}

///|
test "impact report json exposes review counters" {
  let (before, document, alice) = impact_fixture(false)
  let (after, _, _) = impact_fixture(true)
  let report = @moonpolicykit.analyze_policy_impact(before, after, [
    @moonpolicykit.CheckRequest::new(document, "view", alice),
  ])
  assert_eq(
    report.to_json(),
    "{\"requests\":1,\"newly_allowed\":1,\"newly_denied\":0,\"unchanged\":0,\"privilege_expansion\":true}",
  )
}
