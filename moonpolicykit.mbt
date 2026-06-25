///|
pub(all) struct ObjectRef {
  kind : String
  id : String
} derive(Debug, Eq)

///|
pub(all) struct SubjectRef {
  kind : String
  id : String
  relation : String
} derive(Debug, Eq)

///|
pub(all) struct RelationTuple {
  object : ObjectRef
  relation : String
  subject : SubjectRef
} derive(Debug, Eq)

///|
pub(all) struct PolicyRule {
  object_namespace : String
  permission : String
  source_relation : String
  target_permission : String
  effect : Int
} derive(Debug, Eq)

///|
pub(all) struct PolicyEngine {
  tuples : Array[RelationTuple]
  rules : Array[PolicyRule]
  max_depth : Int
} derive(Debug)

///|
pub fn ObjectRef::new(kind : String, id : String) -> ObjectRef {
  { kind, id }
}

///|
pub fn ObjectRef::key(self : ObjectRef) -> String {
  "\{self.kind}:\{self.id}"
}

///|
pub fn SubjectRef::direct(kind : String, id : String) -> SubjectRef {
  { kind, id, relation: "" }
}

///|
pub fn SubjectRef::userset(
  kind : String,
  id : String,
  relation : String,
) -> SubjectRef {
  { kind, id, relation }
}

///|
pub fn SubjectRef::object(self : SubjectRef) -> ObjectRef {
  ObjectRef::new(self.kind, self.id)
}

///|
pub fn SubjectRef::key(self : SubjectRef) -> String {
  if self.relation == "" {
    "\{self.kind}:\{self.id}"
  } else {
    "\{self.kind}:\{self.id}#\{self.relation}"
  }
}

///|
pub fn RelationTuple::new(
  object : ObjectRef,
  relation : String,
  subject : SubjectRef,
) -> RelationTuple {
  { object, relation, subject }
}

///|
pub fn RelationTuple::key(self : RelationTuple) -> String {
  "\{self.object.key()}#\{self.relation}@\{self.subject.key()}"
}

///|
pub fn PolicyRule::direct_allow(
  object_namespace : String,
  permission : String,
  source_relation : String,
) -> PolicyRule {
  {
    object_namespace,
    permission,
    source_relation,
    target_permission: "",
    effect: 1,
  }
}

///|
pub fn PolicyRule::direct_deny(
  object_namespace : String,
  permission : String,
  source_relation : String,
) -> PolicyRule {
  {
    object_namespace,
    permission,
    source_relation,
    target_permission: "",
    effect: -1,
  }
}

///|
pub fn PolicyRule::traverse_allow(
  object_namespace : String,
  permission : String,
  source_relation : String,
  target_permission : String,
) -> PolicyRule {
  {
    object_namespace,
    permission,
    source_relation,
    target_permission,
    effect: 1,
  }
}

///|
pub fn PolicyRule::traverse_deny(
  object_namespace : String,
  permission : String,
  source_relation : String,
  target_permission : String,
) -> PolicyRule {
  {
    object_namespace,
    permission,
    source_relation,
    target_permission,
    effect: -1,
  }
}

///|
pub fn PolicyEngine::new(max_depth? : Int = 16) -> PolicyEngine {
  {
    tuples: [],
    rules: [],
    max_depth: if max_depth < 1 {
      1
    } else {
      max_depth
    },
  }
}

///|
pub fn PolicyEngine::add_tuple(
  self : PolicyEngine,
  tuple : RelationTuple,
) -> Bool {
  for current in self.tuples {
    if current == tuple {
      return false
    }
  }
  self.tuples.push(tuple)
  true
}

///|
pub fn PolicyEngine::remove_tuple(
  self : PolicyEngine,
  tuple : RelationTuple,
) -> Bool {
  for i = 0; i < self.tuples.length(); i = i + 1 {
    if self.tuples[i] == tuple {
      ignore(self.tuples.remove(i))
      return true
    }
  }
  false
}

///|
pub fn PolicyEngine::add_rule(self : PolicyEngine, rule : PolicyRule) -> Bool {
  for current in self.rules {
    if current == rule {
      return false
    }
  }
  self.rules.push(rule)
  true
}

///|
pub fn PolicyEngine::tuple_count(self : PolicyEngine) -> Int {
  self.tuples.length()
}

///|
pub fn PolicyEngine::rule_count(self : PolicyEngine) -> Int {
  self.rules.length()
}
