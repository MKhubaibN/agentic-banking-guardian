package guardian_test

import data.guardian

# Every vector in vectors.json: the specification's worked examples plus generated random cases.
test_all_vectors if {
	every v in data.vectors {
		d := guardian.decision with input as v.input
		d.level == v.expect.level
		d.rules == v.expect.rules
	}
}

test_vector_count if count(data.vectors) >= 400

test_unknown_tool_is_refused if {
	v := data.vectors[0]
	d := guardian.decision with input as object.union(v.input, {"tool": "teleport"})
	d.level == "L6"
}
