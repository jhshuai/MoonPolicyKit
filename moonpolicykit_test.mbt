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

///|
test "direct relationship grants permission" {
  let engine = @moonpolicykit.PolicyEngine::new()
  let doc = @moonpolicykit.ObjectRef::new("document", "roadmap")
  let alice = @moonpolicykit.SubjectRef::direct("user", "alice")
  ignore(
    engine.add_tuple(@moonpolicykit.RelationTuple::new(doc, "viewer", alice)),
  )
  ignore(
    engine.add_rule(
      @moonpolicykit.PolicyRule::direct_allow("document", "view", "viewer"),
    ),
  )
  let result = engine.check(doc, "view", alice)
  assert_true(result.allowed)
  assert_eq(result.reason, "allow")
}

///|
test "group userset expands membership" {
  let engine = @moonpolicykit.PolicyEngine::new()
  let doc = @moonpolicykit.ObjectRef::new("document", "roadmap")
  let group = @moonpolicykit.ObjectRef::new("group", "developers")
  let alice = @moonpolicykit.SubjectRef::direct("user", "alice")
  ignore(
    engine.add_tuple(@moonpolicykit.RelationTuple::new(group, "member", alice)),
  )
  ignore(
    engine.add_tuple(
      @moonpolicykit.RelationTuple::new(
        doc,
        "viewer",
        @moonpolicykit.SubjectRef::userset("group", "developers", "member"),
      ),
    ),
  )
  ignore(
    engine.add_rule(
      @moonpolicykit.PolicyRule::direct_allow("document", "view", "viewer"),
    ),
  )
  let result = engine.check(doc, "view", alice)
  assert_true(result.allowed)
  assert_true(result.to_json().contains("match userset"))
}

///|
test "parent resource can delegate permission" {
  let engine = @moonpolicykit.PolicyEngine::new()
  let folder = @moonpolicykit.ObjectRef::new("folder", "engineering")
  let doc = @moonpolicykit.ObjectRef::new("document", "roadmap")
  let alice = @moonpolicykit.SubjectRef::direct("user", "alice")
  ignore(
    engine.add_tuple(@moonpolicykit.RelationTuple::new(folder, "viewer", alice)),
  )
  ignore(
    engine.add_tuple(
      @moonpolicykit.RelationTuple::new(
        doc,
        "parent",
        @moonpolicykit.SubjectRef::direct("folder", "engineering"),
      ),
    ),
  )
  ignore(
    engine.add_rule(
      @moonpolicykit.PolicyRule::direct_allow("folder", "view", "viewer"),
    ),
  )
  ignore(
    engine.add_rule(
      @moonpolicykit.PolicyRule::traverse_allow(
        "document", "view", "parent", "view",
      ),
    ),
  )
  assert_true(engine.check(doc, "view", alice).allowed)
}

///|
test "explicit deny overrides allow" {
  let engine = @moonpolicykit.PolicyEngine::new()
  let doc = @moonpolicykit.ObjectRef::new("document", "payroll")
  let alice = @moonpolicykit.SubjectRef::direct("user", "alice")
  ignore(
    engine.add_tuple(@moonpolicykit.RelationTuple::new(doc, "viewer", alice)),
  )
  ignore(
    engine.add_tuple(@moonpolicykit.RelationTuple::new(doc, "blocked", alice)),
  )
  ignore(
    engine.add_rule(
      @moonpolicykit.PolicyRule::direct_allow("document", "view", "viewer"),
    ),
  )
  ignore(
    engine.add_rule(
      @moonpolicykit.PolicyRule::direct_deny("document", "view", "blocked"),
    ),
  )
  let result = engine.check(doc, "view", alice)
  assert_false(result.allowed)
  assert_true(result.denied)
  assert_eq(result.reason, "explicit-deny")
}

///|
test "missing relationship defaults to no access" {
  let engine = @moonpolicykit.PolicyEngine::new()
  let doc = @moonpolicykit.ObjectRef::new("document", "roadmap")
  let bob = @moonpolicykit.SubjectRef::direct("user", "bob")
  ignore(
    engine.add_rule(
      @moonpolicykit.PolicyRule::direct_allow("document", "view", "viewer"),
    ),
  )
  let result = engine.check(doc, "view", bob)
  assert_false(result.allowed)
  assert_false(result.denied)
  assert_eq(result.reason, "no-matching-rule")
}

///|
test "cyclic usersets terminate and report cycle" {
  let engine = @moonpolicykit.PolicyEngine::new(max_depth=8)
  let group_a = @moonpolicykit.ObjectRef::new("group", "a")
  let group_b = @moonpolicykit.ObjectRef::new("group", "b")
  let doc = @moonpolicykit.ObjectRef::new("document", "roadmap")
  let alice = @moonpolicykit.SubjectRef::direct("user", "alice")
  ignore(
    engine.add_tuple(
      @moonpolicykit.RelationTuple::new(
        group_a,
        "member",
        @moonpolicykit.SubjectRef::userset("group", "b", "member"),
      ),
    ),
  )
  ignore(
    engine.add_tuple(
      @moonpolicykit.RelationTuple::new(
        group_b,
        "member",
        @moonpolicykit.SubjectRef::userset("group", "a", "member"),
      ),
    ),
  )
  ignore(
    engine.add_tuple(
      @moonpolicykit.RelationTuple::new(
        doc,
        "viewer",
        @moonpolicykit.SubjectRef::userset("group", "a", "member"),
      ),
    ),
  )
  ignore(
    engine.add_rule(
      @moonpolicykit.PolicyRule::direct_allow("document", "view", "viewer"),
    ),
  )
  let result = engine.check(doc, "view", alice)
  assert_false(result.allowed)
  assert_true(result.cycle_detected)
}

///|
test "batch checks preserve request order" {
  let engine = @moonpolicykit.PolicyEngine::new()
  let a = @moonpolicykit.ObjectRef::new("document", "a")
  let b = @moonpolicykit.ObjectRef::new("document", "b")
  let alice = @moonpolicykit.SubjectRef::direct("user", "alice")
  ignore(
    engine.add_tuple(@moonpolicykit.RelationTuple::new(a, "viewer", alice)),
  )
  ignore(
    engine.add_rule(
      @moonpolicykit.PolicyRule::direct_allow("document", "view", "viewer"),
    ),
  )
  let results = engine.check_many([
    @moonpolicykit.CheckRequest::new(a, "view", alice),
    @moonpolicykit.CheckRequest::new(b, "view", alice),
  ])
  assert_true(results[0].allowed)
  assert_false(results[1].allowed)
}

///|
test "filter allowed supports resource list queries" {
  let engine = @moonpolicykit.PolicyEngine::new()
  let a = @moonpolicykit.ObjectRef::new("document", "a")
  let b = @moonpolicykit.ObjectRef::new("document", "b")
  let alice = @moonpolicykit.SubjectRef::direct("user", "alice")
  ignore(
    engine.add_tuple(@moonpolicykit.RelationTuple::new(b, "viewer", alice)),
  )
  ignore(
    engine.add_rule(
      @moonpolicykit.PolicyRule::direct_allow("document", "view", "viewer"),
    ),
  )
  let visible = engine.filter_allowed([a, b], "view", alice)
  assert_eq(visible.length(), 1)
  assert_eq(visible[0].key(), b.key())
}

///|
test "policy stats summarizes model vocabulary" {
  let engine = @moonpolicykit.PolicyEngine::new()
  ignore(
    engine.add_tuple(
      @moonpolicykit.RelationTuple::new(
        @moonpolicykit.ObjectRef::new("document", "a"),
        "viewer",
        @moonpolicykit.SubjectRef::direct("user", "alice"),
      ),
    ),
  )
  ignore(
    engine.add_rule(
      @moonpolicykit.PolicyRule::direct_allow("document", "view", "viewer"),
    ),
  )
  let stats = engine.stats()
  assert_eq(stats.tuples, 1)
  assert_eq(stats.object_kinds, 2)
  assert_true(stats.to_json().contains("\"permissions\":1"))
}

///|
test "validation accepts a complete direct policy" {
  let engine = @moonpolicykit.PolicyEngine::new()
  ignore(
    engine.add_tuple(
      @moonpolicykit.RelationTuple::new(
        @moonpolicykit.ObjectRef::new("document", "a"),
        "viewer",
        @moonpolicykit.SubjectRef::direct("user", "alice"),
      ),
    ),
  )
  ignore(
    engine.add_rule(
      @moonpolicykit.PolicyRule::direct_allow("document", "view", "viewer"),
    ),
  )
  assert_eq(engine.validate().length(), 0)
}

///|
test "validation reports dangling traversal" {
  let engine = @moonpolicykit.PolicyEngine::new()
  ignore(
    engine.add_tuple(
      @moonpolicykit.RelationTuple::new(
        @moonpolicykit.ObjectRef::new("document", "a"),
        "parent",
        @moonpolicykit.SubjectRef::direct("folder", "root"),
      ),
    ),
  )
  ignore(
    engine.add_rule(
      @moonpolicykit.PolicyRule::traverse_allow(
        "document", "view", "parent", "view",
      ),
    ),
  )
  let issues = engine.validate()
  assert_eq(issues.length(), 1)
  assert_eq(issues[0].code, "dangling-traversal")
}

///|
test "policy json snapshot includes tuples and rules" {
  let engine = @moonpolicykit.PolicyEngine::new(max_depth=12)
  ignore(
    engine.add_tuple(
      @moonpolicykit.RelationTuple::new(
        @moonpolicykit.ObjectRef::new("document", "a"),
        "viewer",
        @moonpolicykit.SubjectRef::direct("user", "alice"),
      ),
    ),
  )
  ignore(
    engine.add_rule(
      @moonpolicykit.PolicyRule::direct_allow("document", "view", "viewer"),
    ),
  )
  let json = engine.to_json()
  assert_true(json.contains("\"max_depth\":12"))
  assert_true(json.contains("document:a"))
  assert_true(json.contains("\"effect\":1"))
}
