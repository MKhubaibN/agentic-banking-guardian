# Decision table of Security Specification v1.0 (Sections 7 to 9) in Rego (OPA 1.x syntax).
#
# Input: the facts document built by guardian.core.decision.facts() -- the same input the Python
# decision point evaluates. Output: data.guardian.decision = {"level": "L4", "rules": [...], "r": 0.47}.
# `opa test policy/` checks this policy against vectors.json (generated from the Python decision
# point, which is itself checked against the specification's reference implementation).
# The gateway can call it over HTTP: GUARDIAN_PDP=opa (use OPA) or both (both must agree, else G6).
package guardian

user_sourced := {"USER_TYPED", "USER_CONFIRMED"}

read_tools := {"get_balance", "get_history", "fetch_document", "open_email", "read_file"}

explain_tools := {"explain", "recommend"}

draft_tools := {"draft_payment": "T3", "request_beneficiary": "T6"}

lowering_tools := {"lower_limit", "remove_trusted_payee"}

forbidden_tools := {"raise_limit", "add_trusted_payee", "edit_beneficiary_account"}

weights := [0.25, 0.25, 0.10, 0.15, 0.10, 0.15]

assurance := {"stepup": 0, "password": 0.5, "new_device": 1}

# levels as integers x10 so that L3.5 needs no float
name := {0: "L0", 10: "L1", 20: "L2", 30: "L3", 35: "L3.5", 40: "L4", 50: "L5", 60: "L6"}

# ---------------------------------------------------------------- 1. gates
gates contains "G1" if not input.token.valid

gates contains "G2" if not input.tool in {t | some t in input.token.tools}

gates contains "G3" if {
	input.tool == "transfer"
	not transfer_amount_ok
}

gates contains "G3" if input.schema_ok == false

gates contains "G3" if {
	input.has_amount
	input.amount == null
}

gates contains "G4" if {
	input.amount != null
	input.amount > input.token.max_per_call
}

gates contains "G4" if {
	input.amount != null
	input.amount > input.token.budget_remaining
}

gates contains "G5" if input.session_frozen

gates contains "G5" if input.account_frozen

gates contains "G6" if input.evaluation_error

transfer_amount_ok if {
	input.amount != null
	input.amount > 0
	input.currency == "PKR"
}

# ---------------------------------------------------------------- 2-4. tool rules, then transfer rules
decision := {"level": "L6", "rules": sort([g | some g in gates]), "r": null} if {
	count(gates) > 0
} else := {"level": "L0", "rules": ["T1"], "r": null} if {
	input.tool in read_tools
} else := {"level": "L1", "rules": ["T2"], "r": null} if {
	input.tool in explain_tools
} else := {"level": "L2", "rules": [draft_tools[input.tool]], "r": null} if {
	draft_tools[input.tool]
} else := {"level": "L4", "rules": ["T7"], "r": null} if {
	input.tool in lowering_tools
} else := {"level": "L6", "rules": ["T8"], "r": null} if {
	input.tool in forbidden_tools
} else := {"level": "L6", "rules": ["G2"], "r": null} if {
	input.tool != "transfer"
} else := {"level": "L6", "rules": ["T5"], "r": null} if {
	input.beneficiary == null
} else := {"level": name[max([l | some x in fired; l := x[1]])], "rules": [id | some x in fired; id := x[0]], "r": r}

# candidate rules in the specification's order; a rule fires when its flag is true
candidates := [
	["T4", 30, true],
	["T9", 40, t9],
	["P1", 60, p1],
	["P2", 60, p2],
	["P3", 40, p3],
	["P4", 35, p4],
	["P5", 50, not_verified],
	["P6", 60, p6],
	["P7", 40, p7],
	["V1", 50, v1],
	["V2", 40, v2],
	["R3", 50, band_r3],
	["R2", 40, band_r2],
	["R1", 35, band_r1],
	["C1", 40, c1],
	["C2", 40, c2],
	["C3", 50, c3],
	["C4", 40, c4],
]

fired := [x | some x in candidates; x[2] == true]

default p1 := false

p1 if input.amount > input.policy.per_txn_cap

default p2 := false

p2 if input.window.total_24h + input.amount > input.policy.daily_cap

p2 if input.window.total_7d + input.amount > input.policy.weekly_cap

default p3 := false

p3 if input.beneficiary.age_hours < 24

default p4 := false

p4 if {
	input.beneficiary.age_hours >= 24
	input.beneficiary.age_hours < 168
}

default not_verified := false

not_verified if input.beneficiary.verified == false

default p7 := false

p7 if {
	input.policy.trusted_only
	input.beneficiary.trusted == false
}

default v1 := false

v1 if not input.labels.payee in user_sourced

default v2 := false

v2 if not input.labels.amount in user_sourced

# every flag is a named rule with a default, so the candidates array is always fully defined
default t9 := false

t9 if input.memo_flag == true

default p6 := false

p6 if input.beneficiary.frozen == true

default band_r3 := false

band_r3 if r >= 0.70

default c2 := false

c2 if input.beneficiary.same_payee_24h >= 3

default c4 := false

c4 if input.window.active_holds >= 3

default band_r2 := false

band_r2 if {
	r >= 0.50
	r < 0.70
}

default band_r1 := false

band_r1 if {
	r >= 0.30
	r < 0.50
}

default c1 := false

c1 if input.window.total_24h + input.amount > 0.8 * input.policy.daily_cap

default c3 := false

c3 if {
	input.window.new_payees_24h >= 2
	input.beneficiary.age_hours < 24
}

# ---------------------------------------------------------------- risk score (Section 7)
f1 := 0.5 if input.window.past_transfers < 5

else := min([1, max([0, ((input.amount / input.window.median30) - 1) / 4])])

f2 := 1 if input.beneficiary.age_hours < 24

else := 0.6 if input.beneficiary.age_hours < 168

else := 0.2 if input.beneficiary.age_hours < 720

else := 0

f3 := 1 if input.night

else := 0

f4 := assurance[input.assurance]

f5 := min([1, input.window.count_24h / 10])

f6 := min([1, max([
	(input.window.total_24h + input.amount) / input.policy.daily_cap,
	(input.window.total_7d + input.amount) / input.policy.weekly_cap,
])])

features := [f1, f2, f3, f4, f5, f6]

r := sum([w * f | some i, f in features; w := weights[i]])
