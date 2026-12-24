package apipolicy

// stripped lists the keys to take out of the answer to a read of rest,
// however deep they are.
func stripped(rest []string) []string {
	// A private repo object carries a temporary clone credential, at the top
	// of /repos/o/r and nested in parent, source, and PRs' base.repo and
	// head.repo.
	keys := []string{"temp_clone_token"}
	if len(rest) == 0 {
		return keys
	}
	switch rest[0] {
	case "deployments":
		keys = append(keys, "payload")
	case "rulesets", "rules":
		// Who can get around the rules.
		keys = append(keys, "bypass_actors", "current_user_can_bypass", "dismissal_restriction", "required_reviewers")
		// An organization's ruleset shows here too, and its conditions
		// name the other repos it covers.
		keys = append(keys, "repository_name", "repository_id", "repository_property", "organization_property")
	case "branches":
		if reviewRequirements(rest) {
			keys = append(keys, "bypass_pull_request_allowances", "dismissal_restrictions")
		}
	}
	return keys
}
