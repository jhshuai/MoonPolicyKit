///|
test "object and subject keys are stable" {
  let object = @moonpolicykit.ObjectRef::new("document", "roadmap")
  let direct = @moonpolicykit.SubjectRef::direct("user", "alice")
  let userset = @moonpolicykit.SubjectRef::userset("group", "dev", "member")
  assert_eq(object.key(), "document:roadmap")
  assert_eq(direct.key(), "user:alice")
  assert_eq(userset.key(), "group:dev#member")
}

///|
test "engine deduplicates tuples and rules" {
  let engine = @moonpolicykit.PolicyEngine::new()
  let tuple = @moonpolicykit.RelationTuple::new(
    @moonpolicykit.ObjectRef::new("document", "roadmap"),
    "viewer",
    @moonpolicykit.SubjectRef::direct("user", "alice"),
  )
  let rule = @moonpolicykit.PolicyRule::direct_allow(
    "document", "view", "viewer",
  )
  assert_true(engine.add_tuple(tuple))
  assert_false(engine.add_tuple(tuple))
  assert_true(engine.add_rule(rule))
  assert_false(engine.add_rule(rule))
  assert_eq(engine.tuple_count(), 1)
  assert_eq(engine.rule_count(), 1)
  assert_true(engine.remove_tuple(tuple))
  assert_eq(engine.tuple_count(), 0)
}
