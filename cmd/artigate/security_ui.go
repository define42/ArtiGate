package main

import (
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed ui/security.html
var securityPageHTML string

//nolint:gochecknoglobals // Parsed once and rendered concurrently without mutation.
var securityTemplate = template.Must(template.New("security").Parse(securityPageHTML))

const securityPageSize = 40

type securityPageData struct {
	Query, Subject, Digest string
	Previous, Next         string
	Status                 scanSecurityStatus
	Lookup                 bool
	Rows                   []securityRow
	Detail                 *scanCatalogDetail
	Freshness              string
	History                []securityHistory
	Age, Advisory          string
	Embedded               bool
}

type securityHistory struct {
	Name     string
	Modified time.Time
	Current  bool
}

type securityRow struct {
	scanCatalogArtifact

	Freshness string
}

func (s *HighServer) serveSecurityPage(w http.ResponseWriter, r *http.Request, lookup bool) {
	q := r.URL.Query()
	data := securityPageData{Query: q.Get("q"), Subject: q.Get("subject"), Digest: strings.TrimPrefix(q.Get("sha256"), "sha256:"), Lookup: lookup, Status: s.securityStatus()}
	data.Embedded = q.Get("embedded") == "1"
	data.Advisory = q.Get("advisory")
	if !lookup {
		data.Advisory = securityAdvisory(data.Query)
	}
	if !data.Status.Database.Built.IsZero() {
		data.Age = databaseAge(time.Since(data.Status.Database.Built))
	}
	if !validSecurityQuery(data, q) {
		http.Error(w, "invalid security report query", http.StatusBadRequest)
		return
	}
	catalog, err := s.securityCatalog()
	if err == nil {
		err = s.readSecurityPage(r, catalog, q, &data)
	}
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "unable to read security catalog", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'")
	if r.Method != http.MethodHead {
		_ = securityTemplate.Execute(w, &data)
	}
}

func securityAdvisory(q string) string {
	id := strings.ToUpper(strings.TrimSpace(q))
	if !strings.HasPrefix(id, "CVE-") && !strings.HasPrefix(id, "GHSA-") {
		return ""
	}
	return id
}

func databaseAge(age time.Duration) string {
	if age < 0 {
		return "future build date"
	}
	if age < 24*time.Hour {
		return fmt.Sprintf("%dh old", int(age.Hours()))
	}
	return fmt.Sprintf("%dd old", int(age.Hours()/24))
}

func validSecurityQuery(d securityPageData, q url.Values) bool {
	if len(d.Query) > 1024 || len(d.Advisory) > 256 || len(d.Subject) > 4096 || (d.Digest != "" && !recoveryValidDigest(d.Digest)) {
		return false
	}
	if p := q.Get("page"); p != "" {
		n, err := strconv.ParseUint(p, 10, 24)
		if err != nil || n == 0 {
			return false
		}
	}
	if !d.Lookup {
		return true
	}
	if q.Has("bundle") || q.Has("key") {
		return validScanBundleID(q.Get("bundle")) && recoveryValidDigest(q.Get("key"))
	}
	return d.Subject != "" || d.Digest != ""
}

func (s *HighServer) readSecurityPage(r *http.Request, c *scanCatalog, q url.Values, data *securityPageData) error {
	if data.Lookup && q.Has("bundle") {
		return s.readSecurityDetail(r, c, data, q.Get("bundle"), q.Get("key"))
	}
	page, _ := strconv.Atoi(q.Get("page"))
	page = max(1, page)
	offset := (page - 1) * securityPageSize
	var rows []scanCatalogArtifact
	var err error
	if data.Lookup {
		rows, err = c.lookup(r.Context(), data.Subject, data.Digest, securityPageSize+1, offset)
	} else {
		rows, err = c.search(r.Context(), data.Query, securityPageSize+1, offset)
	}
	if err != nil {
		return err
	}
	if data.Lookup && page == 1 && len(rows) == 1 {
		return s.readSecurityDetail(r, c, data, rows[0].BundleID, rows[0].Key)
	}
	if page > 1 {
		q.Set("page", strconv.Itoa(page-1))
		data.Previous = r.URL.Path + "?" + q.Encode()
	}
	if len(rows) > securityPageSize {
		q.Set("page", strconv.Itoa(page+1))
		data.Next = r.URL.Path + "?" + q.Encode()
		rows = rows[:securityPageSize]
	}
	for _, row := range rows {
		data.Rows = append(data.Rows, securityRow{row, displayScanFreshness(data.Status, row)})
	}
	return nil
}

func displayScanFreshness(status scanSecurityStatus, a scanCatalogArtifact) string {
	if v := status.freshness(a.DBSchema, a.DBBuilt); v != "Current" {
		return v
	}
	return "Current for installed database"
}

func (s *HighServer) readSecurityDetail(r *http.Request, c *scanCatalog, data *securityPageData, bundle, key string) error {
	detail, err := c.detailAdvisory(r.Context(), bundle, key, data.Advisory)
	if err != nil {
		return err
	}
	data.Detail = &detail
	data.Freshness = displayScanFreshness(data.Status, detail.scanCatalogArtifact)
	dir := filepath.Join(s.cfg.Root, "scan-reports", bundle, key, "history")
	current, _ := os.Stat(filepath.Join(filepath.Dir(dir), "grype.json"))
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || !validScanReportLeaf("history/"+e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			return err
		}
		data.History = append(data.History, securityHistory{e.Name(), info.ModTime().UTC(), current != nil && os.SameFile(info, current)})
	}
	sort.SliceStable(data.History, func(i, j int) bool { return data.History[i].Modified.After(data.History[j].Modified) })
	return nil
}

func securityLink(label, subject, digest string) UIDownload {
	params := url.Values{
		"subject": {subject},
		"sha256":  {catalogDigest(digest)},
	}
	return UIDownload{Label: label, URL: "/reports/artifact?" + params.Encode()}
}

// These download routes map directly to signed file paths. Read each digest
// from the selected file, even for releases with several downloadable files.
func (s *HighServer) localDownloadSecurity(downloads []UIDownload) []UIDownload {
	var links []UIDownload
	for _, download := range downloads {
		rel := strings.TrimPrefix(download.URL, "/")
		if validateRelPath(rel) != nil {
			continue
		}
		if digest, err := s.detailDigests.get(filepath.Join(s.downloadDir, filepath.FromSlash(rel))); err == nil {
			links = append(links, securityLink(download.Label, rel, digest))
		}
	}
	return links
}
