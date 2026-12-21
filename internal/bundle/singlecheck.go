package bundle

import (
	"errors"
	"fmt"
)

// ErrSiblingValidations marks an engine policy that does not have exactly
// one validation (enable-independent-bundle-authoring task 5.1).
//
// Under EngineContract each policy is one independently assessed check
// with its own Rule_Id/Check_Id. Kyverno reports the validations of one
// ValidatingPolicy as one result: when one validation fails, the results
// of its sibling validations are not reported (#362). So format v2
// content and bundle projects give each check its own policy with exactly
// one validation, and refuse every other shape instead of relying on
// sibling reports.
var ErrSiblingValidations = errors.New("policy is not a single-validation check")

// CheckSingleValidation refuses an engine policy document whose
// spec.validations is not a list with exactly one entry.
func CheckSingleValidation(policy map[string]any) error {
	spec, _ := policy["spec"].(map[string]any)
	raw, present := spec["validations"]
	list, ok := raw.([]any)
	switch {
	case !present:
		return fmt.Errorf("%w: spec.validations is missing; declare exactly one validation", ErrSiblingValidations)
	case !ok:
		return fmt.Errorf("%w: spec.validations must be a list with exactly one validation", ErrSiblingValidations)
	case len(list) != 1:
		return fmt.Errorf("%w: spec.validations has %d entries; Kyverno reports the validations of one policy as one result, "+
			"so a failing validation hides the results of the others. Write one policy with one validation for each "+
			"independently assessed check, each with its own ruleID and checkID", ErrSiblingValidations, len(list))
	}
	return nil
}
