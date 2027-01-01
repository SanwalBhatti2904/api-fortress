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

	"github.com/SanwalBhatti2904/api-fortress/internal/analyzer"
	"github.com/SanwalBhatti2904/api-fortress/internal/engine"
	"github.com/SanwalBhatti2904/api-fortress/internal/secrets"
	"github.com/SanwalBhatti2904/api-fortress/internal/server"
	"github.com/SanwalBhatti2904/api-fortress/internal/storage"
	"github.com/SanwalBhatti2904/api-fortress/internal/sysconfig"
)

func main() {
	var (
		addr        = flag.String("addr", "127.0.0.1:8421", "listen address")
		dataDir     = flag.String("data", defaultDataDir(), "data directory (database, vault, reports)")
		webDir      = flag.String("web", defaultWebDir(), "frontend directory")
		analyzerBin = flag.String("analyzer", "", "path to the Rust analyzer binary (optional; falls back to Go checks)")
		openBrowser = flag.Bool("open", true, "open the dashboard in the default browser")
		sysConfig   = flag.String("sysconfig", "", "path to sys.config.json (default: search ./, next to the binary and two levels up; or $APIFORTRESS_SYSCONFIG)")
	)
	flag.Parse()

	// sys.config.json: startup-only configuration (local test mode). Strictly validated,
	// and checked BEFORE anything is opened so a bad file fails fast and loudly.
	var exeDir string
	if exe, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exe)
	}
	cwd, _ := os.Getwd()
	sysCfg, err := sysconfig.Load(sysconfig.Find(*sysConfig, exeDir, cwd))
	if err != nil {
		log.Fatalf("%v", err)
	}
	if err := sysconfig.ValidateBind(sysCfg, *addr); err != nil {
		log.Fatalf("%v", err)
	}
	if sysCfg.Path != "" {
		log.Printf("sys config: %s (local_test_mode=%v)", sysCfg.Path, sysCfg.LocalTestMode)
	}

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
	srv.SetLocalTest(sysCfg)
	handler := srv.Routes()

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatalf("listen %s: %v", *addr, err)
	}
	url := fmt.Sprintf("http://%s", ln.Addr().String())
	fmt.Println(banner(url))
	if sysCfg.LocalTestMode {
		fmt.Println(localTestBanner(sysCfg.DirectScanOnly()))
	}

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

func localTestBanner(directOnly bool) string {
	ui := "full dashboard"
	if directOnly {
		ui = "direct-scan dashboard"
	}
	return `  ┌──────────────────────────────────────────────────────────────────────┐
  │  LOCAL TEST MODE IS ON (sys.config.json)                             │
  │  • Direct scans of loopback addresses only (localhost, 127.x, ::1)   │
  │  • No target authorization or active-scan confirmation prompts       │
  │  • Still GET/HEAD/OPTIONS only; metadata IPs and redirects blocked   │
  │  • UI: ` + fmt.Sprintf("%-62s", ui) + `│
  │  Set "local_test_mode": false (or remove the file) to turn it off.   │
  └──────────────────────────────────────────────────────────────────────┘
`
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
