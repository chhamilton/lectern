package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/state"
)

func cmdOAuthClient(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: lectern oauth-client <add|list|remove> [flags]")
	}
	sub := args[0]
	rest := args[1:]

	defaultDB := filepath.Join(envOrDefault("LECTERN_DATA_DIR", "."), "db", "state.db")
	defaultDB = envOrDefault("LECTERN_STATE_DB", defaultDB)
	defaultServer := envOrDefault("LECTERN_SERVER_URL", "")
	defaultToken := envOrDefault("LECTERN_TOKEN", envOrDefault("LECTERN_PAT", ""))

	switch sub {
	case "add":
		fs := newFlagSet("oauth-client add")
		dbPath := fs.String("state-db", defaultDB, "path to state.db (used when --server is unset)")
		serverURL := fs.String("server", defaultServer, "optional Lectern public server URL (requires --token with wiki:admin)")
		token := fs.String("token", defaultToken, "wiki:admin bearer token when --server is set")
		clientID := fs.String("client-id", "", "unique OAuth 2.1 client_id")
		clientName := fs.String("name", "", "display name shown on /oauth/consent")
		redirectURIs := fs.String("redirect-uris", "", "comma-separated HTTPS (or loopback HTTP) redirect URIs")
		scopes := fs.String("scopes", "wiki:read,wiki:propose,wiki:ingest,offline_access", "comma-separated allowed OAuth scopes")
		trust := fs.String("trust", auth.TrustExternalUntrusted, "actor trust level (external_untrusted or owner_trusted)")
		confidential := fs.Bool("confidential", false, "generate a client_secret for client_secret_basic / client_secret_post")
		jsonOut := fs.Bool("json", false, "output JSON")
		if err := fs.Parse(rest); err != nil {
			return err
		}

		ctx := context.Background()
		var (
			cl        *state.OAuthClient
			rawSecret string
		)
		if strings.TrimSpace(*serverURL) != "" {
			var resp struct {
				Client       state.OAuthClient `json:"client"`
				ClientSecret string            `json:"client_secret"`
			}
			err := callAdminReviewJSON(ctx, *serverURL, *token, http.MethodPost, "/api/v1/oauth/clients", map[string]any{
				"client_id":       *clientID,
				"client_name":     *clientName,
				"redirect_uris":   splitCSV(*redirectURIs),
				"allowed_scopes":  splitCSV(*scopes),
				"trust_level":     strings.TrimSpace(*trust),
				"generate_secret": *confidential,
			}, &resp)
			if err != nil {
				return err
			}
			cl = &resp.Client
			rawSecret = resp.ClientSecret
		} else {
			db, err := state.Open(ctx, *dbPath)
			if err != nil {
				return err
			}
			defer func() { _ = db.Close() }()

			cl, rawSecret, err = db.UpsertOAuthClient(ctx, state.UpsertOAuthClientOpts{
				ClientID:       *clientID,
				ClientName:     *clientName,
				ClientKind:     state.ClientKindStatic,
				GenerateSecret: *confidential,
				RedirectURIs:   splitCSV(*redirectURIs),
				AllowedScopes:  splitCSV(*scopes),
				TrustLevel:     strings.TrimSpace(*trust),
			})
			if err != nil {
				return err
			}
		}

		if *jsonOut {
			out := map[string]any{"client": cl}
			if rawSecret != "" {
				out["client_secret"] = rawSecret
			}
			return writePrettyJSON(stdout, out)
		}
		_, _ = fmt.Fprintf(stdout, "client_id: %s\nclient_name: %s\ntrust_level: %s\nredirect_uris: %s\nscopes: %s\n",
			cl.ClientID, cl.ClientName, cl.TrustLevel, strings.Join(cl.RedirectURIs, ","), strings.Join(cl.AllowedScopes, ","))
		if rawSecret != "" {
			_, _ = fmt.Fprintf(stdout, "client_secret: %s\n", rawSecret)
		}
		return nil

	case "list":
		fs := newFlagSet("oauth-client list")
		dbPath := fs.String("state-db", defaultDB, "path to state.db (used when --server is unset)")
		serverURL := fs.String("server", defaultServer, "optional Lectern public server URL (requires --token with wiki:admin)")
		token := fs.String("token", defaultToken, "wiki:admin bearer token when --server is set")
		jsonOut := fs.Bool("json", false, "output JSON")
		if err := fs.Parse(rest); err != nil {
			return err
		}

		ctx := context.Background()
		var clients []state.OAuthClient
		if strings.TrimSpace(*serverURL) != "" {
			if err := callAdminReviewJSON(ctx, *serverURL, *token, http.MethodGet, "/api/v1/oauth/clients", nil, &clients); err != nil {
				return err
			}
		} else {
			db, err := state.Open(ctx, *dbPath)
			if err != nil {
				return err
			}
			defer func() { _ = db.Close() }()

			var lerr error
			clients, lerr = db.ListOAuthClients(ctx)
			if lerr != nil {
				return lerr
			}
		}
		if clients == nil {
			clients = []state.OAuthClient{}
		}
		if *jsonOut {
			return writePrettyJSON(stdout, clients)
		}
		for _, cl := range clients {
			status := "active"
			if cl.RevokedAt != "" {
				status = "revoked"
			}
			_, _ = fmt.Fprintf(stdout, "%s  [%s]  kind=%s  trust=%s  (%s)\n",
				cl.ClientID, status, cl.ClientKind, cl.TrustLevel, cl.ClientName)
		}
		return nil

	case "remove", "revoke":
		fs := newFlagSet("oauth-client remove")
		dbPath := fs.String("state-db", defaultDB, "path to state.db (used when --server is unset)")
		serverURL := fs.String("server", defaultServer, "optional Lectern public server URL (requires --token with wiki:admin)")
		token := fs.String("token", defaultToken, "wiki:admin bearer token when --server is set")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return errors.New("usage: lectern oauth-client remove [--state-db <path> | --server <url> --token <pat>] <client-id>")
		}

		ctx := context.Background()
		targetID := strings.TrimSpace(fs.Arg(0))
		if strings.TrimSpace(*serverURL) != "" {
			if err := callAdminReviewJSON(ctx, *serverURL, *token, http.MethodDelete, "/api/v1/oauth/clients/"+url.PathEscape(targetID), nil, nil); err != nil {
				return err
			}
		} else {
			db, err := state.Open(ctx, *dbPath)
			if err != nil {
				return err
			}
			defer func() { _ = db.Close() }()

			if _, err := db.RevokeOAuthClient(ctx, targetID); err != nil {
				return err
			}
		}
		_, _ = fmt.Fprintf(stdout, "revoked oauth client %s\n", targetID)
		return nil

	default:
		return fmt.Errorf("unknown oauth-client subcommand %q (expected add, list, or remove)", sub)
	}
}
