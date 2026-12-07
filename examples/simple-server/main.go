// SPDX-License-Identifier: Apache-2.0
// Example: Simple Secured MCP Server
//
// This example demonstrates how to build a secured MCP server using the
// AegisGate MCP framework. It registers a tool, a resource, and a prompt,
// then serves over TCP with all security layers active.
//
// Run:
//
//	go run ./examples/simple-server --addr :8081 --token «redacted-secret»
//
// Then connect with any MCP client (e.g. Claude Desktop, Cursor) pointing
// at the TCP address. For stdio or Streamable HTTP transport, see the
// library usage section in the README.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	mcp "github.com/aegisgatesecurity/aegisgate-mcp"
)

// toolHandler returns the current time in the requested timezone
// (RFC3339 format). It is the handler for the "get_time" tool.
func toolHandler(ctx context.Context, params map[string]interface{}) (interface{}, error) {
	tz, _ := params["timezone"].(string)
	if tz == "" {
		tz = "UTC"
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return nil, fmt.Errorf("unknown timezone: %s", tz)
	}
	return time.Now().In(loc).Format(time.RFC3339), nil
}

// resourceHandler returns the server configuration as JSON.
// It is the handler for the "config://server/info" resource.
func resourceHandler(cfg *mcp.ServerConfigV2) func(ctx context.Context, uri string) (*mcp.ResourceContent, error) {
	return func(ctx context.Context, uri string) (*mcp.ResourceContent, error) {
		info := map[string]interface{}{
			"version":    mcp.Version,
			"protocol":   mcp.ProtocolVersion,
			"rate_limit": cfg.RateLimitRPM,
		}
		data, _ := json.Marshal(info)
		return &mcp.ResourceContent{
			URI:      uri,
			Text:     string(data),
			MimeType: "application/json",
		}, nil
	}
}

// promptHandler renders the "code_review" prompt for a given file.
func promptHandler(ctx context.Context, args map[string]string) (*mcp.GetPromptResult, error) {
	filename := args["filename"]
	if filename == "" {
		return nil, fmt.Errorf("filename is required")
	}
	language := args["language"]
	if language == "" {
		language = "auto-detect"
	}
	return &mcp.GetPromptResult{
		Description: fmt.Sprintf("Code review for %s (%s)", filename, language),
		Messages: []mcp.PromptMessage{
			{
				Role: "user",
				Content: fmt.Sprintf(
					"Please review the file %s (language: %s) for security vulnerabilities, "+
						"code quality issues, and potential improvements. Focus on: "+
						"1) Input validation 2) Error handling 3) Resource leaks "+
						"4) Race conditions 5) Adherence to %s best practices.",
					filename, language, language,
				),
			},
		},
	}, nil
}

// newServerConfig returns the example server configuration.
func newServerConfig(addr, token string) *mcp.ServerConfigV2 {
	cfg := mcp.DefaultServerConfig()
	cfg.Address = addr
	cfg.AuthToken = token
	cfg.DemoTools = false
	cfg.RateLimitRPM = 120
	cfg.ScanResponses = true
	return cfg
}

// registerTool registers the "get_time" tool. Tools are automatically
// scanned for prompt-injection poisoning at registration time — a
// poisoned description fails with a *ToolPoisoningError and is NOT
// registered.
func registerTool(server *mcp.SecuredMCPServer) error {
	if err := server.RegisterTool("get_time", "Returns the current server time in RFC3339 format", 10, map[string]interface{}{
		"type": "object",
		"properties": map[string]interface{}{
			"timezone": map[string]interface{}{
				"type":        "string",
				"description": "Optional timezone (e.g. America/New_York). Defaults to UTC.",
			},
		},
	}); err != nil {
		return fmt.Errorf("failed to register tool: %w", err)
	}
	return server.RegisterToolHandler("get_time", toolHandler)
}

// registerResource registers the "config://server/info" resource.
func registerResource(server *mcp.SecuredMCPServer, cfg *mcp.ServerConfigV2) error {
	if err := server.RegisterResource(
		"config://server/info",
		"Server Info",
		"Returns server configuration as JSON",
		"application/json",
		resourceHandler(cfg),
	); err != nil {
		return fmt.Errorf("failed to register resource: %w", err)
	}
	return nil
}

// registerPrompt registers the "code_review" prompt.
func registerPrompt(server *mcp.SecuredMCPServer) error {
	if err := server.RegisterPrompt(
		"code_review",
		"Generate a code review prompt for a given file",
		[]mcp.PromptArgument{
			{
				Name:        "filename",
				Description: "The name of the file to review",
				Required:    true,
			},
			{
				Name:        "language",
				Description: "Programming language (auto-detected if omitted)",
				Required:    false,
			},
		},
		promptHandler,
	); err != nil {
		return fmt.Errorf("failed to register prompt: %w", err)
	}
	return nil
}

// setupServer builds a fully configured secured server: a "get_time"
// tool, a "config://server/info" resource, a "code_review" prompt, and
// the built-in policy rules.
func setupServer(addr, token string) (*mcp.SecuredMCPServer, *mcp.ServerConfigV2, error) {
	cfg := newServerConfig(addr, token)

	server, err := mcp.NewSecuredMCPServer(cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create server: %w", err)
	}

	if err := errors.Join(
		registerTool(server),
		registerResource(server, cfg),
		registerPrompt(server),
	); err != nil {
		return nil, nil, err
	}

	// Load built-in policy rules (shell command blocking, file delete restrictions, etc.)
	server.LoadDefaultPolicies()

	return server, cfg, nil
}

// printBanner prints the startup banner describing the running server.
func printBanner(cfg *mcp.ServerConfigV2) {
	fmt.Printf("AegisGate MCP example server v%s (protocol %s)\n", mcp.Version, mcp.ProtocolVersion)
	fmt.Printf("Address: %s\n", cfg.Address)
	fmt.Printf("Tools: 1 | Resources: 1 | Prompts: 1\n")
	if cfg.AuthToken != "" {
		fmt.Println("Auth: enabled (bearer token)")
	} else {
		fmt.Println("Auth: disabled")
	}
}

// mainExit runs the full server lifecycle and returns the process exit
// code. Split from main so the lifecycle (including signal-driven
// graceful shutdown) is testable.
func mainExit() int {
	// Fresh FlagSet so the lifecycle is runnable more than once
	// (in-process tests as well as the real binary).
	fs := flag.NewFlagSet("simple-server", flag.ContinueOnError)
	addr := fs.String("addr", ":8081", "Listen address")
	token := fs.String("token", "", "Bearer token for authentication")
	if err := fs.Parse(os.Args[1:]); err != nil {
		return 2
	}

	server, cfg, err := setupServer(*addr, *token)
	if err != nil {
		log.Println(err)
		return 1
	}

	printBanner(cfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Handle graceful shutdown on SIGINT/SIGTERM
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		fmt.Println("\nShutting down...")
		cancel()
	}()

	if err := server.Start(ctx); err != nil {
		log.Printf("server error: %v", err)
	}

	// Wait for shutdown signal
	<-ctx.Done()
	server.Stop()
	return 0
}

func main() {
	os.Exit(mainExit())
}
