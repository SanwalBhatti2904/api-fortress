// Command apifortress runs the API Fortress local application server.
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/apifortress/api-fortress/internal/analyzer"
	"github.com/apifortress/api-fortress/internal/engine"
	"github.com/apifortress/api-fortress/internal/secrets"
	"github.com/apifortress/api-fortress/internal/server"
	"github.com/apifortress/api-fortress/internal/storage"
)

func main() {
	var (
		addr        = flag.String("addr", "127.0.0.1:8421", "listen address")
		dataDir     = flag.String("data", defaultDataDir(), "data directory (database, vault, reports)")
		webDir      = flag.String("web", defaultWebDir(), "frontend directory")
		analyzerBin = flag.String("analyzer", "", "path to the Rust analyzer binary (optional; falls back to Go checks)")
		openBrowser = flag.Bool("open", true, "open the dashboard in the default browser")
	)
	flag.Parse()

	// Data directory
	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		log.Fatalf("create data dir: %v", err)
	}

	// Storage
	store, err := storage.Open(filepath.Join(*dataDir, "apifortress.db"))
	if err != nil {
		log.Fatalf("open database: %v", err)
	}
	defer store.Close()

	// Secret vault
	vault, err := secrets.New(filepath.Join(*dataDir, "vault"))
	if err != nil {
		log.Fatalf("init vault: %v", err)
	}

	// Rust analyzer bridge (optional)
	bin := *analyzerBin
	if bin == "" {
		bin = findAnalyzer(defaultAnalyzerCandidates(*dataDir))
	}
	bridge := analyzer.New(bin)
	if bin == "" {
		log.Printf("rust analyzer not found; using built-in Go analysis (fully functional)")
	} else {
		log.Printf("rust analyzer: %s", bin)
	}

	// Engine
	eng := engine.New(store, vault, bridge)

	// Server
	srv := server.New(store, vault, eng, bridge, *webDir, *dataDir)
	srv.SetListenAddr(*addr)
	handler := srv.Routes()

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatalf("listen %s: %v", *addr, err)
	}
	url := fmt.Sprintf("http://%s", ln.Addr().String())
	fmt.Println(banner(url))

	if *openBrowser {
		go func() {
			time.Sleep(400 * time.Millisecond)
			openURL(url)
		}()
	}

	log.Printf("API Fortress listening on %s (data: %s)", url, *dataDir)
	if err := http.Serve(ln, handler); err != nil {
		log.Fatalf("serve: %v", err)
	}
}

func banner(url string) string {
	return `
    ___    _________  ____ ___  ____  _____ ____      ____ ___________
   /   |  / ___/ __ \| __ ) __ \/ __ \/ ___// __ \    / __ <  <  <  <  \
  / /| | | |  | |  | |  _ \  _/ | |  | |  | |  | |  / / _ \ \ \ \ \ \ \ \
 / __ | | |__| |  | | |_) | |  | |__| |__| | |  | | / / |_| | | | | | | | |
/_/ |_|  \____\___/|____/|_|   \____\____/_/  |_|/_/ \___\_\_|_|_|_|_|_|_|
                                                                           
  API Security Auditor — local-first, privacy-first, authorized targets only
  Dashboard:  ` + url + `
  Docs:       USAGE.md · PRIVACY.md · SECURITY.md
`
}

// defaultDataDir uses a per-OS application directory.
func defaultDataDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "./data"
	}
	switch runtime.GOOS {
	case "windows":
		return filepath.Join(home, "AppData", "Local", "APIFortress")
	case "darwin":
		return filepath.Join(home, "Library", "Application Support", "APIFortress")
	default:
		return filepath.Join(home, ".local", "share", "apifortress")
	}
}

// defaultWebDir resolves the bundled frontend directory.
func defaultWebDir() string {
	exe, err := os.Executable()
	if err == nil {
		dir := filepath.Dir(exe)
		// next to the binary, or up to two levels above it (build/<os>-<arch>/apifortress)
		for _, rel := range []string{"web", filepath.Join("..", "web"), filepath.Join("..", "..", "web")} {
			cand := filepath.Join(dir, rel)
			if st, err := os.Stat(filepath.Join(cand, "index.html")); err == nil && !st.IsDir() {
				return cand
			}
		}
	}
	// dev layout: repo root
	cand := "web"
	if st, err := os.Stat(cand); err == nil && st.IsDir() {
		return cand
	}
	return "./web"
}

// findAnalyzer probes candidate paths for the Rust analyzer binary.
func findAnalyzer(candidates []string) string {
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	// PATH lookup
	if p, err := exec.LookPath("apifortress-analyzer"); err == nil {
		return p
	}
	return ""
}

func defaultAnalyzerCandidates(dataDir string) []string {
	exe, _ := os.Executable()
	base := "."
	if exe != "" {
		base = filepath.Dir(exe)
	}
	name := "apifortress-analyzer"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return []string{
		filepath.Join(base, name),
		filepath.Join(base, "bin", name),
		filepath.Join(dataDir, name),
	}
}

func openURL(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}
