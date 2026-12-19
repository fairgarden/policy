# METADATA
# description: A decision says what it is, and the package it is in what it is called
# related_resources:
#   - description: documentation
#     ref: https://github.com/fairgarden/policy/blob/main/docs/app/(lib)/overview/rego/page.mdx
# custom:
#   category: policy
package custom.regal.rules.policy["decision-described"]

import data.regal.result
import rego.v1

# A decision is a rule its METADATA marks `entrypoint: true`. Its title and
# description are what members read on the policy page, and what a service
# shows beside the answer, under the title of the package it is in: so it has
# both, written for members, and its package has a title.

# What the METADATA of each decision says, with its rule.
decisions contains [rule, annotation] if {
	some rule in input.rules
	some annotation in rule.annotations
	annotation.entrypoint == true
}

# Whether some words are there.
says(annotation, field) if trim_space(object.get(annotation, field, "")) != ""

package_says(field) if {
	some annotation in input["package"].annotations
	says(annotation, field)
}

report contains violation if {
	some [rule, annotation] in decisions
	some field in ["title", "description"]
	not says(annotation, field)
	name := rule.head.ref[0].value
	violation := object.union(
		result.fail(rego.metadata.chain(), result.location(rule.head)),
		{"description": $"The decision {name} has no {field}, which members read on the policy page"},
	)
}

report contains violation if {
	count(decisions) > 0
	not package_says("title")
	violation := object.union(
		result.fail(rego.metadata.chain(), result.location(input["package"])),
		{"description": "The package of a decision has no title, which members read on the policy page"},
	)
}
