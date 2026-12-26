// SPDX-License-Identifier: Apache-2.0
// Test helper — allow-all authorizer. The handler is now fail-closed on a
// nil authorizer (deny all tools/call), so tests that exercise post-auth
// behavior (param validation, timeouts, scanning, execution) must wire an
// explicit permissive authorizer, making that assumption visible.
package mcpsecurity

import "context"

type allowAllAuthz struct{}

func (allowAllAuthz) Authorize(ctx context.Context, call *AuthorizationCall) (*AuthorizationDecision, error) {
	return &AuthorizationDecision{Allowed: true, Reason: "test allow-all"}, nil
}

// allowAllAuthorizer returns a permissive authorizer for tests.
func allowAllAuthorizer() ToolAuthorizer { return allowAllAuthz{} }
