package proofage

import "context"

// WorkspaceService reads the workspace the keys belong to.
type WorkspaceService struct{ c *core }

// Get returns the workspace (GET /v1/workspace): its flow, mode, age threshold, redirect
// and webhook settings.
func (s *WorkspaceService) Get(ctx context.Context) (*WorkspaceInfo, error) {
	var out WorkspaceInfo
	if err := s.c.do(ctx, "GET", "workspace", nil, nil, &out, requestOptions{}); err != nil {
		return nil, err
	}
	return &out, nil
}

// Consent returns the current consent text (GET /v1/consent). Accept it for a verification
// with Verifications.AcceptConsent, passing ID and TextSHA256.
func (s *WorkspaceService) Consent(ctx context.Context) (*ConsentInfo, error) {
	var out ConsentInfo
	if err := s.c.do(ctx, "GET", "consent", nil, nil, &out, requestOptions{}); err != nil {
		return nil, err
	}
	return &out, nil
}
