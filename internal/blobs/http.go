package blobs

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"

	"github.com/chhamilton/lectern/internal/auth"
	"github.com/chhamilton/lectern/internal/markdown"
)

// NewUploadHandler returns an http.Handler for streaming POST /api/v1/blobs uploads.
// Callers must wrap it with auth.BearerHTTPGuard enforcing wiki:ingest scope.
func NewUploadHandler(store *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, store.MaxBlobBytes)
		defer func() { _ = r.Body.Close() }()

		res, err := store.PutStream(r.Context(), r.Body, r.Header.Get("Content-Type"))
		if err != nil {
			var maxBytesErr *http.MaxBytesError
			var secErr *SecretDetectedError
			switch {
			case errors.As(err, &secErr):
				actor, provider, authMethod := "", "", ""
				if p := auth.PrincipalFromContext(r.Context()); p != nil {
					actor, provider, authMethod = p.ActorID, p.Provider, p.AuthMethod
				}
				log.Printf("SECURITY [T1-SECRET] preflight rejected surface=post_blob actor=%q provider=%q auth=%s findings=%d detail=%q",
					actor, provider, authMethod, len(secErr.Diagnostics), secErr.Detail())
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": secErr.Error()})
			case errors.Is(err, ErrUnsupportedMIME):
				writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": err.Error()})
			case errors.Is(err, ErrEmptyBlob):
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			case errors.Is(err, markdown.ErrInvalidTextualBlob):
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			case errors.Is(err, ErrBlobTooLarge) || errors.As(err, &maxBytesErr):
				writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": ErrBlobTooLarge.Error()})
			case errors.Is(err, ErrQuotaExceeded):
				writeJSON(w, http.StatusInsufficientStorage, map[string]string{"error": err.Error()})
			default:
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			}
			return
		}

		status := http.StatusCreated
		if res.Deduplicated {
			status = http.StatusOK
		}
		writeJSON(w, status, res)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
