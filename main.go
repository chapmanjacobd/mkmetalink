package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"hash"
	"io"
	"log"
	"math"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/alecthomas/kong"
	"github.com/jackpal/bencode-go"
)

const (
	P_MIN       = 256 * 1024
	P_CAP       = 4 * 1024 * 1024
	P_MAX       = 64 * 1024 * 1024
	N_THRESHOLD = 7500
	CHUNK_SIZE  = 32 * 1024 * 1024
)

func calculatePieceSize(total int64) int64 {
	if total <= 0 {
		return P_MIN
	}

	logExp := math.Floor(math.Log2(float64(total)) - 10)
	baseLog := int64(math.Max(float64(P_MIN), math.Pow(2, logExp)))
	current := min(baseLog, P_CAP)

	currentPieces := float64(total) / float64(current)
	if currentPieces > N_THRESHOLD {
		target := float64(total) / N_THRESHOLD
		stepped := min(max(int64(math.Pow(2, math.Ceil(math.Log2(target)))), P_MIN), P_MAX)
		current = stepped
	}

	if current < P_MIN {
		current = P_MIN
	}
	return current
}

func tarRelPath(name string) (string, error) {
	slashed := path.Clean(filepath.ToSlash(name))
	rel := filepath.Clean(filepath.FromSlash(slashed))
	if slashed == "." || slashed == ".." || strings.HasPrefix(slashed, "../") ||
		strings.HasPrefix(slashed, "/") || filepath.IsAbs(rel) ||
		filepath.VolumeName(rel) != "" || rel == ".." ||
		strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("unsafe tar entry path %q", name)
	}
	return rel, nil
}

func formatBytes(b int64) string {
	if b == 0 {
		return "0 B"
	}

	size := float64(b)
	base := 1024.0
	units := []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"}

	i := math.Floor(math.Log(size) / math.Log(base))

	// Bound the index
	if i >= float64(len(units)) {
		i = float64(len(units) - 1)
	}

	return fmt.Sprintf("%.1f %s", size/math.Pow(base, i), units[int(i)])
}

func progressPercent(processed, total int64) float64 {
	if total <= 0 {
		return 100
	}
	return float64(processed) / float64(total) * 100
}

// ---------- Metalink (RFC5854) XML structs ----------

type Metalink struct {
	XMLName   xml.Name       `xml:"metalink"`
	XMLNs     string         `xml:"xmlns,attr"`
	Version   string         `xml:"version,attr,omitempty"`
	Metaurls  []MetaURL      `xml:"metaurl,omitempty"`
	Files     []MetalinkFile `xml:"file"`
	Signature *MetaSignature `xml:"signature,omitempty"`
}

type MetaURL struct {
	Priority  int    `xml:"priority,attr,omitempty"`
	MediaType string `xml:"mediatype,attr,omitempty"`
	Name      string `xml:"name,attr,omitempty"`
	Value     string `xml:",chardata"`
}

type MetalinkFile struct {
	Name     string        `xml:"name,attr"`
	Size     int64         `xml:"size"`
	Hash     MetaHash      `xml:"hash"`
	Pieces   MetaPieces    `xml:"pieces"`
	URLs     []MetalinkURL `xml:"url,omitempty"`
	Metaurls []MetaURL     `xml:"metaurl,omitempty"`
}

type MetaHash struct {
	Type  string `xml:"type,attr"`
	Value string `xml:",chardata"`
}

type MetaPieces struct {
	Type   string          `xml:"type,attr"`
	Length int64           `xml:"length,attr"`
	Hashes []MetaPieceHash `xml:"hash"`
}

type MetaPieceHash struct {
	Type  string `xml:"type,attr,omitempty"`
	Value string `xml:",chardata"`
}

type MetalinkURL struct {
	Priority int    `xml:"priority,attr,omitempty"`
	Value    string `xml:",chardata"`
}

type MetaSignature struct {
	Mediatype string `xml:"mediatype,attr"`
	Value     string `xml:",chardata"`
}

// ---------- Torrent structures (bencode) ----------

type Torrent struct {
	Announce     string      `bencode:"announce"`
	AnnounceList [][]string  `bencode:"announce-list,omitempty"`
	URLList      []string    `bencode:"url-list,omitempty"`
	Info         TorrentInfo `bencode:"info"`
}

type TorrentInfo struct {
	PieceLength int64             `bencode:"piece length"`
	Pieces      string            `bencode:"pieces"`
	Name        string            `bencode:"name"`
	Length      int64             `bencode:"length,omitempty"`
	Files       []TorrentFileInfo `bencode:"files,omitempty"`
	Private     int64             `bencode:"private,omitempty"`
	Source      string            `bencode:"source,omitempty"`
}

type TorrentFileInfo struct {
	Length int64    `bencode:"length"`
	Path   []string `bencode:"path"`
}

var CLI struct {
	Sign     string   `help:"If set, sign the generated Metalink with this GPG --local-user (key id)" optional:"" aliases:"pgp,gpg"`
	Tracker  string   `help:"Tracker URL for the torrent's announce (default privtracker)" default:"https://privtracker.com/metalink/announce"`
	OutDir   string   `help:"Optional output directory for generated files. Default: input file's parent directory or input directory" short:"o" optional:""`
	Modify   string   `help:"Reuse hashes from an existing Metalink or torrent. Files match by relative path and size" type:"path" placeholder:"PATH" optional:""`
	Mirrors  []string `name:"mirrors" short:"m" help:"HTTPS mirrors (if directory: base URLs)"`
	Stdin    bool     `help:"Read one file from standard input. PATH is then the file name (it does not need to exist); use --size or --size-hint for the piece size" optional:""`
	StdinTar bool     `name:"stdin-tar" help:"Read an uncompressed tar stream from standard input. PATH is then the package name (it does not need to exist); regular files are hashed as a multi-file package" optional:""`
	Size     int64    `help:"With --stdin or --stdin-tar: exact total size of the file contents in bytes. A mismatch is an error" optional:""`
	SizeHint int64    `name:"size-hint" help:"With --stdin or --stdin-tar: estimated total size of the file contents in bytes, used only to choose the piece size before reading" optional:""`

	Path string `arg:"" name:"path" help:"File or directory to package"`
}

type FileInfo struct {
	RelPath string
	Size    int64
}

type FileHashResult struct {
	RelPath           string
	Size              int64
	FileSHA256        string   // hex encoded
	SHA256PieceHashes []string // for Metalink
	SHA1PieceHashes   []string // for Torrent
	Err               error
}

type ReusableMetadata struct {
	// HashResults holds imported hash records grouped by file size. Same-size
	// records with different content remain separate candidates; matching is
	// resolved by relative path or by an unambiguous size pairing.
	HashResults map[int64][]FileHashResult
	// Files from the Metalink, in document order.
	MetaFiles []FileInfo
	// Piece size used for the Metalink's SHA-256 pieces. 0 when the Metalink
	// has no pieces, or when the files disagree on the size.
	MetaPieceLength int64
	Torrent         *Torrent
	MetaFound       bool
	TorFound        bool
}

type MultiHasher struct {
	// SHA-1 for torrent (crosses file boundaries)
	torrentPieceSize    int64
	torrentPieceCounter int64
	torrentPieceSHA1    hash.Hash
	torrentPieces       *bytes.Buffer

	// SHA-256 for current file
	fileSHA256 hash.Hash

	// SHA-256 for per-file pieces (resets at file boundaries)
	metaPieceSize        int64
	filePieceSHA256      hash.Hash
	filePieceBuffer      int64
	currentFilePieceList []string
	currentFileByteCount int64
	currentFileRelPath   string

	results []FileHashResult
}

// NewMultiHasher returns a hasher that computes both streams at once.
// metaPieceSize fixes the SHA-256 per-file pieces (Metalink) and
// torrentPieceSize fixes the SHA-1 stream that crosses file boundaries
// (torrent). They are independent and may differ, for example when the
// imported Metalink and torrent record different piece sizes.
func NewMultiHasher(metaPieceSize, torrentPieceSize int64) *MultiHasher {
	return &MultiHasher{
		metaPieceSize:       metaPieceSize,
		torrentPieceSize:    torrentPieceSize,
		torrentPieceCounter: 0,
		torrentPieceSHA1:    sha1.New(),
		torrentPieces:       new(bytes.Buffer),
		fileSHA256:          sha256.New(),
		filePieceSHA256:     sha256.New(),
	}
}

func equalSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (mh *MultiHasher) SkipFile(relPath string, size int64, sha256 string, sha256Pieces []string, sha1Pieces []string) {
	mh.results = append(mh.results, FileHashResult{
		RelPath:           relPath,
		Size:              size,
		FileSHA256:        sha256,
		SHA256PieceHashes: sha256Pieces,
		SHA1PieceHashes:   sha1Pieces,
	})
}

func (mh *MultiHasher) StartFile(relPath string) {
	mh.currentFileRelPath = relPath
	mh.fileSHA256.Reset()
	mh.filePieceSHA256.Reset()
	mh.filePieceBuffer = 0
	mh.currentFilePieceList = nil
	mh.currentFileByteCount = 0
}

// Write processes a chunk of data
func (mh *MultiHasher) Write(data []byte) error {
	// Update file-level SHA-256
	mh.fileSHA256.Write(data)
	mh.currentFileByteCount += int64(len(data))

	offset := 0
	for offset < len(data) {
		// Process file-piece SHA-256 (resets at file boundaries)
		spaceLeftFile := mh.metaPieceSize - mh.filePieceBuffer
		toWriteFile := min(int64(len(data)-offset), spaceLeftFile)

		chunk := data[offset : offset+int(toWriteFile)]
		mh.filePieceSHA256.Write(chunk)
		mh.filePieceBuffer += toWriteFile

		// Check if file piece is complete
		if mh.filePieceBuffer == mh.metaPieceSize {
			h := mh.filePieceSHA256.Sum(nil)
			mh.currentFilePieceList = append(mh.currentFilePieceList, hex.EncodeToString(h))
			mh.filePieceSHA256.Reset()
			mh.filePieceBuffer = 0
		}

		offset += int(toWriteFile)
	}

	// Process torrent pieces (crosses file boundaries)
	offset = 0
	for offset < len(data) {
		spaceLeftTorrent := mh.torrentPieceSize - mh.torrentPieceCounter
		toWriteTorrent := min(int64(len(data)-offset), spaceLeftTorrent)

		chunk := data[offset : offset+int(toWriteTorrent)]
		mh.torrentPieceSHA1.Write(chunk)
		mh.torrentPieceCounter += toWriteTorrent
		offset += int(toWriteTorrent)

		// Check if torrent piece is complete
		if mh.torrentPieceCounter == mh.torrentPieceSize {
			sum := mh.torrentPieceSHA1.Sum(nil)
			mh.torrentPieces.Write(sum)
			mh.torrentPieceSHA1.Reset()
			mh.torrentPieceCounter = 0
		}
	}

	return nil
}

func (mh *MultiHasher) EndFile() FileHashResult {
	// Finalize file-level SHA-256
	fileSHA256Hex := hex.EncodeToString(mh.fileSHA256.Sum(nil))

	// Finalize last partial file piece if any
	if mh.filePieceBuffer > 0 {
		h := mh.filePieceSHA256.Sum(nil)
		mh.currentFilePieceList = append(mh.currentFilePieceList, hex.EncodeToString(h))
	}

	result := FileHashResult{
		RelPath:           mh.currentFileRelPath,
		Size:              mh.currentFileByteCount,
		FileSHA256:        fileSHA256Hex,
		SHA256PieceHashes: mh.currentFilePieceList,
		Err:               nil,
	}

	mh.results = append(mh.results, result)
	return result
}

func (mh *MultiHasher) Finalize() {
	// Finalize last torrent piece if partial
	if mh.torrentPieceCounter > 0 {
		sum := mh.torrentPieceSHA1.Sum(nil)
		mh.torrentPieces.Write(sum)
	}
}

func (mh *MultiHasher) GetTorrentPieces() []byte {
	return mh.torrentPieces.Bytes()
}

func (mh *MultiHasher) GetResults() []FileHashResult {
	return mh.results
}

func (mh *MultiHasher) SetTorrentPieces(pieces []byte) {
	mh.torrentPieces.Reset()
	mh.torrentPieces.Write(pieces)
}

// commonPackagePrefix returns the leading path component shared by every entry,
// or "" when there is no single shared component. Mirrors how this tool emits
// metalinks ("<package>/<path>").
func commonPackagePrefix(relpaths []string) string {
	if len(relpaths) == 0 {
		return ""
	}
	parts := strings.Split(filepath.ToSlash(relpaths[0]), "/")
	if len(parts) < 2 {
		return ""
	}
	prefix := parts[0]
	for _, p := range relpaths[1:] {
		parts := strings.Split(filepath.ToSlash(p), "/")
		if len(parts) < 2 || parts[0] != prefix {
			return ""
		}
	}
	return prefix
}

func loadReusableMetadata(path string) (*ReusableMetadata, error) {
	base := strings.TrimSuffix(path, ".meta4")
	base = strings.TrimSuffix(base, ".torrent")

	res := make(map[int64][]FileHashResult)

	// addResult records an imported file. Same-size records are merged when
	// they describe the same content (for example a Metalink and torrent entry
	// for one file) and kept as separate candidates when their hashes disagree.
	addResult := func(size int64, r FileHashResult) {
		for i := range res[size] {
			existing := res[size][i]
			if cleanReusePath(existing.RelPath) != cleanReusePath(r.RelPath) {
				continue
			}
			conflict := false
			if existing.FileSHA256 != "" && r.FileSHA256 != "" && existing.FileSHA256 != r.FileSHA256 {
				conflict = true
			}
			if len(existing.SHA256PieceHashes) > 0 && len(r.SHA256PieceHashes) > 0 && !equalSlices(existing.SHA256PieceHashes, r.SHA256PieceHashes) {
				conflict = true
			}
			if len(existing.SHA1PieceHashes) > 0 && len(r.SHA1PieceHashes) > 0 && !equalSlices(existing.SHA1PieceHashes, r.SHA1PieceHashes) {
				conflict = true
			}
			if conflict {
				continue
			}
			if r.FileSHA256 == "" {
				r.FileSHA256 = existing.FileSHA256
			}
			if len(r.SHA256PieceHashes) == 0 {
				r.SHA256PieceHashes = existing.SHA256PieceHashes
			}
			if len(r.SHA1PieceHashes) == 0 {
				r.SHA1PieceHashes = existing.SHA1PieceHashes
			}
			res[size][i] = r
			return
		}
		res[size] = append(res[size], r)
	}

	metaFound := false
	var metaFiles []FileInfo
	var metaPieceLength int64
	metaPath := base + ".meta4"
	if metaData, err := os.ReadFile(metaPath); err == nil {
		var meta Metalink
		if err := xml.Unmarshal(metaData, &meta); err != nil {
			log.Printf("Warning: ignoring %s: invalid Metalink XML: %v", metaPath, err)
		} else {
			metaFound = true
			relPaths := make([]string, 0, len(meta.Files))
			for _, f := range meta.Files {
				metaFiles = append(metaFiles, FileInfo{RelPath: f.Name, Size: f.Size})
				relPaths = append(relPaths, f.Name)
			}
			prefix := commonPackagePrefix(relPaths)
			for _, f := range meta.Files {
				var fileSHA256 string
				if strings.ToLower(f.Hash.Type) == "sha-256" {
					fileSHA256 = f.Hash.Value
				}
				var sha256Pieces []string
				if strings.ToLower(f.Pieces.Type) == "sha-256" {
					for _, ph := range f.Pieces.Hashes {
						sha256Pieces = append(sha256Pieces, ph.Value)
					}
				}
				if len(sha256Pieces) > 0 {
					if metaPieceLength == 0 {
						metaPieceLength = f.Pieces.Length
					} else if metaPieceLength != f.Pieces.Length {
						metaPieceLength = 0
					}
				}
				if fileSHA256 == "" && len(sha256Pieces) == 0 {
					continue
				}
				key := f.Name
				if prefix != "" {
					parts := strings.Split(filepath.ToSlash(f.Name), "/")
					if len(parts) > 1 {
						key = strings.Join(parts[1:], "/")
					}
				}
				relPath := filepath.FromSlash(key)
				r := FileHashResult{
					RelPath:           relPath,
					Size:              f.Size,
					FileSHA256:        fileSHA256,
					SHA256PieceHashes: sha256Pieces,
				}
				addResult(f.Size, r)
			}
		}
	}

	// Try loading the torrent.
	var torFound bool
	var tor *Torrent
	torPath := base + ".torrent"
	if torData, err := os.ReadFile(torPath); err == nil {
		var t Torrent
		if err := bencode.Unmarshal(bytes.NewReader(torData), &t); err == nil {
			pieces := []byte(t.Info.Pieces)
			if t.Info.PieceLength <= 0 {
				log.Printf("Warning: ignoring %s: invalid torrent piece length %d", torPath, t.Info.PieceLength)
			} else if len(pieces)%20 != 0 {
				log.Printf("Warning: ignoring %s: invalid torrent pieces length %d", torPath, len(pieces))
			} else {
				torFound = true
				tor = &t
				numPieces := len(pieces) / 20
				if len(t.Info.Files) > 0 {
					var currentOffset int64
					for _, f := range t.Info.Files {
						startPiece := currentOffset / t.Info.PieceLength
						endPiece := (currentOffset + f.Length - 1) / t.Info.PieceLength

						var phs []string
						for p := startPiece; p <= endPiece && p < int64(numPieces); p++ {
							phs = append(phs, hex.EncodeToString(pieces[p*20:(p+1)*20]))
						}

						r := FileHashResult{
							RelPath:         filepath.FromSlash(strings.Join(f.Path, "/")),
							Size:            f.Length,
							SHA1PieceHashes: phs,
						}
						addResult(f.Length, r)
						currentOffset += f.Length
					}
				} else if t.Info.Name != "" && t.Info.Length >= 0 {
					var phs []string
					for p := range numPieces {
						phs = append(phs, hex.EncodeToString(pieces[p*20:(p+1)*20]))
					}
					r := FileHashResult{
						RelPath:         filepath.FromSlash(t.Info.Name),
						Size:            t.Info.Length,
						SHA1PieceHashes: phs,
					}
					addResult(t.Info.Length, r)
				}
			}
		} else {
			log.Printf("Warning: ignoring %s: invalid torrent metadata: %v", torPath, err)
		}
	}

	if len(res) == 0 && tor == nil && len(metaFiles) == 0 {
		return nil, fmt.Errorf("no reusable metadata found at %s(.meta4/.torrent)", base)
	}

	return &ReusableMetadata{
		HashResults:     res,
		MetaFiles:       metaFiles,
		MetaPieceLength: metaPieceLength,
		Torrent:         tor,
		MetaFound:       metaFound,
		TorFound:        torFound,
	}, nil
}

func filesFromReusableMetadata(path string, hashes map[int64][]FileHashResult, metaFiles []FileInfo, tor *Torrent) ([]FileInfo, bool, error) {
	if tor != nil {
		if len(tor.Info.Files) > 0 {
			files := make([]FileInfo, 0, len(tor.Info.Files))
			for _, file := range tor.Info.Files {
				files = append(files, FileInfo{
					RelPath: filepath.Join(file.Path...),
					Size:    file.Length,
				})
			}
			return files, true, nil
		}
		if tor.Info.Length > 0 || (tor.Info.Name != "" && tor.Info.Length >= 0) {
			return []FileInfo{{
				RelPath: filepath.Base(path),
				Size:    tor.Info.Length,
			}}, false, nil
		}
	}

	// Prefer the Metalink's own file list: the size-keyed hash map cannot
	// represent multiple distinct files that share a size.
	var imported []FileInfo
	if len(metaFiles) > 0 {
		imported = append(imported, metaFiles...)
	} else {
		for _, results := range hashes {
			for _, result := range results {
				imported = append(imported, FileInfo{RelPath: result.RelPath, Size: result.Size})
			}
		}
		sort.Slice(imported, func(i, j int) bool {
			return imported[i].RelPath < imported[j].RelPath
		})
	}

	if len(imported) == 0 {
		return nil, false, fmt.Errorf("cannot infer files from reusable metadata")
	}

	// A single metadata file may still represent a directory when its recorded
	// path nests below the package root, for example "<pkg>/sub/only.txt".
	isDir := len(imported) > 1 || strings.HasSuffix(path, string(os.PathSeparator)) || strings.Contains(filepath.ToSlash(imported[0].RelPath), "/")

	// mkmetalink emits "<package>/<path>" in the Metalink. When every metadata
	// file shares the same leading directory, strip that package prefix so the
	// result does not depend on the metadata's own (possibly renamed) name.
	stripPrefix := ""
	if isDir {
		relPaths := make([]string, len(imported))
		for i, file := range imported {
			relPaths[i] = file.RelPath
		}
		stripPrefix = commonPackagePrefix(relPaths)
	}

	files := make([]FileInfo, 0, len(imported))
	for _, file := range imported {
		relPath := filepath.FromSlash(file.RelPath)
		if !isDir {
			relPath = filepath.Base(path)
		} else if stripPrefix != "" {
			parts := strings.Split(filepath.ToSlash(relPath), "/")
			relPath = filepath.FromSlash(strings.Join(parts[1:], "/"))
			if relPath == "." || relPath == "" {
				relPath = filepath.Base(file.RelPath)
			}
		}
		files = append(files, FileInfo{RelPath: relPath, Size: file.Size})
	}
	return files, isDir, nil
}

// canReuseTorrentPieces reports whether the imported torrent's SHA-1 pieces
// can be written as-is into the output. The torrent piece size must match.
// The output file layout must also have the same ordered file lengths. Paths
// are not compared so a renamed file can still reuse pieces when the content
// order is unchanged.
func canReuseTorrentPieces(files []FileInfo, tor *Torrent, torrentPieceSize int64) bool {
	if tor == nil || tor.Info.PieceLength != torrentPieceSize {
		return false
	}
	if len(tor.Info.Files) == 0 {
		return len(files) == 1 && tor.Info.Length == files[0].Size
	}
	if len(files) != len(tor.Info.Files) {
		return false
	}
	for i, fi := range files {
		if fi.Size != tor.Info.Files[i].Length {
			return false
		}
	}
	return true
}

func cleanReusePath(p string) string {
	if p == "" {
		return ""
	}
	return filepath.Clean(p)
}

// planReuse selects imported records that can be reused for the target files
// without reading them. Matching favors exact relative path and size, then
// pairs an unmatched new path with an unmatched missing path when the size is
// unique on both sides (an unambiguous rename). A path match with a different
// size is treated as changed content and is hashed fresh.
//
// metaPieceLength is the Metalink's piece size (0 when unknown). SHA-256 piece
// hashes are dropped when it is unknown; reusing them would emit a <pieces>
// whose size does not match the hashes.
func planReuse(files []FileInfo, imported *ReusableMetadata, pathExists bool) map[string]FileHashResult {
	reused := make(map[string]FileHashResult)
	if imported == nil {
		return reused
	}

	type candidate struct {
		rec  FileHashResult
		used bool
	}
	var candidates []*candidate
	for _, records := range imported.HashResults {
		for _, rec := range records {
			candidates = append(candidates, &candidate{rec: rec})
		}
	}
	sort.Slice(candidates, func(i, j int) bool {
		a, b := candidates[i].rec, candidates[j].rec
		if a.RelPath != b.RelPath {
			return a.RelPath < b.RelPath
		}
		if a.Size != b.Size {
			return a.Size < b.Size
		}
		return a.FileSHA256 < b.FileSHA256
	})

	pathIndex := make(map[string][]*candidate)
	metaPaths := make(map[string]bool)
	for _, c := range candidates {
		p := cleanReusePath(c.rec.RelPath)
		if p == "" {
			continue
		}
		metaPaths[p] = true
		pathIndex[p] = append(pathIndex[p], c)
	}
	diskPaths := make(map[string]bool)
	for _, fi := range files {
		diskPaths[cleanReusePath(fi.RelPath)] = true
	}

	matchedFile := make(map[int]bool)
	for i, fi := range files {
		p := cleanReusePath(fi.RelPath)
		for _, c := range pathIndex[p] {
			if c.used || c.rec.Size != fi.Size {
				continue
			}
			reused[fi.RelPath] = c.rec
			c.used = true
			matchedFile[i] = true
			break
		}
		if !matchedFile[i] && pathExists && len(pathIndex[p]) > 0 {
			log.Printf("Warning: metadata for %s has size %s but the file is %s; rehashing", fi.RelPath, formatBytes(pathIndex[p][0].rec.Size), formatBytes(fi.Size))
		}
	}

	// Rename detection: only consider files whose path is absent from the
	// metadata and records whose original path is absent from disk. Pair them
	// only when the size identifies exactly one file and one record.
	targetsBySize := make(map[int64][]int)
	for i, fi := range files {
		if matchedFile[i] {
			continue
		}
		if metaPaths[cleanReusePath(fi.RelPath)] {
			continue
		}
		targetsBySize[fi.Size] = append(targetsBySize[fi.Size], i)
	}
	candidatesBySize := make(map[int64][]*candidate)
	for _, c := range candidates {
		if c.used {
			continue
		}
		p := cleanReusePath(c.rec.RelPath)
		if p != "" && diskPaths[p] {
			continue
		}
		candidatesBySize[c.rec.Size] = append(candidatesBySize[c.rec.Size], c)
	}
	for size, targets := range targetsBySize {
		cs := candidatesBySize[size]
		if len(targets) != 1 || len(cs) != 1 {
			continue
		}
		i := targets[0]
		reused[files[i].RelPath] = cs[0].rec
		cs[0].used = true
	}

	for relPath, rec := range reused {
		if len(rec.SHA256PieceHashes) == 0 || imported.MetaPieceLength > 0 {
			continue
		}
		// The piece hashes can never be written: the Metalink's piece size is
		// unknown or inconsistent. When the file exists it is re-read (and its
		// pieces re-hashed); when the path is missing the file is dropped.
		if pathExists {
			log.Printf("Warning: SHA-256 piece hashes for %s were generated with a different piece size; rehashing pieces", relPath)
		} else {
			log.Printf("Warning: SHA-256 piece hashes for %s were generated with a different piece size; cannot reuse the file", relPath)
		}
		rec.SHA256PieceHashes = nil
		reused[relPath] = rec
	}
	return reused
}

// canSkipReuse reports whether a file can be written from the imported hashes
// without reading it. The file must have a file SHA-256 hash (with pieces,
// unless the file is empty) when the Metalink needs it, and the torrent as a
// whole must be reusable when the torrent needs it.
func canSkipReuse(fi FileInfo, reused FileHashResult, needSHA256, needSHA1, canReuseTorrent bool) bool {
	hasSHA256 := reused.FileSHA256 != "" && (len(reused.SHA256PieceHashes) > 0 || fi.Size == 0)
	return (!needSHA256 || hasSHA256) && (!needSHA1 || canReuseTorrent)
}

// importedHashCount returns the number of imported files. Each size group holds
// one record per distinct content candidate; a Metalink and torrent entry for
// the same path is merged into one record.
func importedHashCount(m *ReusableMetadata) int {
	unique := 0
	for _, records := range m.HashResults {
		unique += len(records)
	}
	return unique
}

func main() {
	ctx := kong.Parse(&CLI)
	_ = ctx

	stdinMode := CLI.Stdin || CLI.StdinTar
	if CLI.Stdin && CLI.StdinTar {
		log.Fatalf("--stdin and --stdin-tar cannot be used together")
	}
	if !stdinMode {
		if CLI.Size != 0 {
			log.Fatalf("--size requires --stdin or --stdin-tar (the size of files on disk is read from the file)")
		}
		if CLI.SizeHint != 0 {
			log.Fatalf("--size-hint requires --stdin or --stdin-tar (the size of files on disk is read from the file)")
		}
	} else {
		modeName := "--stdin"
		if CLI.StdinTar {
			modeName = "--stdin-tar"
		}
		if CLI.Modify != "" {
			log.Fatalf("%s and --modify cannot be used together: --modify reuses hashes of files on disk", modeName)
		}
		if CLI.Size < 0 {
			log.Fatalf("--size must be greater than 0: give the exact total size of the file contents in bytes")
		}
		if CLI.SizeHint < 0 {
			log.Fatalf("--size-hint must be greater than 0: give an estimate of the total size of the file contents in bytes")
		}
		if CLI.Size != 0 && CLI.SizeHint != 0 {
			log.Fatalf("--size and --size-hint cannot be used together: --size checks the exact size, --size-hint only chooses the piece size")
		}
		if CLI.Size == 0 && CLI.SizeHint == 0 {
			log.Fatalf("%s requires --size (exact input size) or --size-hint (estimate used to choose the piece size)", modeName)
		}
		if CLI.Path == "" || CLI.Path == "." || CLI.Path == ".." ||
			filepath.Base(CLI.Path) != CLI.Path || strings.ContainsAny(CLI.Path, `/\`) {
			if CLI.Stdin {
				log.Fatalf("--stdin PATH is the file name only, not a path: %q (use -o/--out-dir for the output directory)", CLI.Path)
			}
			log.Fatalf("--stdin-tar PATH is the package name only, not a path: %q (use -o/--out-dir for the output directory)", CLI.Path)
		}
	}
	sizeEstimate := CLI.Size
	exactSize := CLI.Size != 0
	if CLI.SizeHint != 0 {
		sizeEstimate = CLI.SizeHint
		exactSize = false
	}

	// With --stdin or --stdin-tar, PATH is only a name: it is not read and need
	// not exist.
	var info os.FileInfo
	var err error
	if !stdinMode {
		info, err = os.Stat(CLI.Path)
		if err != nil && (CLI.Modify == "" || !os.IsNotExist(err)) {
			log.Fatalf("stat %s: %v", CLI.Path, err)
		}
	}
	pathExists := stdinMode || err == nil
	if !pathExists {
		log.Printf("Warning: path %s does not exist; using reusable metadata to generate output without reading it", CLI.Path)
	}

	var imported *ReusableMetadata

	if CLI.Modify != "" {
		var err error
		imported, err = loadReusableMetadata(CLI.Modify)
		if err != nil {
			log.Printf("Warning: failed to load reusable metadata: %v", err)
		} else {
			source := ""
			if imported.MetaFound && imported.TorFound {
				source = "Metalink and Torrent"
			} else if imported.MetaFound {
				source = "Metalink"
			} else if imported.TorFound {
				source = "Torrent"
			}
			fmt.Printf("Imported %d unique hashes from %s (%s)\n", importedHashCount(imported), CLI.Modify, source)
		}
	}

	var files []FileInfo
	var total int64
	isDir := false

	// Copy the imported metadata into plain fields. Nil maps and slices are
	// safe for the lookups and iteration used below.
	var importedHashes map[int64][]FileHashResult
	var importedFiles []FileInfo
	var importedTorrent *Torrent
	var importedPieceLength int64
	var metaFound, torFound bool
	if imported != nil {
		importedHashes = imported.HashResults
		importedFiles = imported.MetaFiles
		importedTorrent = imported.Torrent
		importedPieceLength = imported.MetaPieceLength
		metaFound = imported.MetaFound
		torFound = imported.TorFound
	}

	if CLI.Stdin {
		files = []FileInfo{{RelPath: filepath.Base(CLI.Path), Size: sizeEstimate}}
		total = sizeEstimate
	} else if CLI.StdinTar {
		isDir = true
		// files and total are populated while reading the tar stream.
	} else if !pathExists {
		files, isDir, err = filesFromReusableMetadata(CLI.Path, importedHashes, importedFiles, importedTorrent)
		if err != nil {
			log.Fatalf("cannot use missing path %s: %v", CLI.Path, err)
		}
		for _, file := range files {
			total += file.Size
		}
	} else if info.IsDir() {
		isDir = true
		err = filepath.WalkDir(CLI.Path, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.Type().IsRegular() {
				return nil
			}
			rel, err := filepath.Rel(CLI.Path, path)
			if err != nil {
				return err
			}
			fi, err := d.Info()
			if err != nil {
				return err
			}
			files = append(files, FileInfo{RelPath: rel, Size: fi.Size()})
			total += fi.Size()
			return nil
		})
		if err != nil {
			log.Fatalf("walk: %v", err)
		}
	} else {
		files = []FileInfo{{RelPath: filepath.Base(CLI.Path), Size: info.Size()}}
		total = info.Size()
	}

	if !CLI.StdinTar && len(files) == 0 {
		log.Fatalf("no files found under %s", CLI.Path)
	}

	pieceBasis := total
	if stdinMode {
		pieceBasis = sizeEstimate
	}
	metaPieceSize := calculatePieceSize(pieceBasis)
	torrentPieceSize := calculatePieceSize(pieceBasis)

	if CLI.Modify != "" {
		// Under --modify, the piece sizes come from the imported metadata.
		// Recomputing them would break the reused piece hashes, so files are
		// only dropped, never re-pieced. The Metalink (per-file SHA-256) and
		// torrent (SHA-1 across file boundaries) streams are independent; each
		// adopts its own imported piece size.
		if importedTorrent != nil && torrentPieceSize != importedTorrent.Info.PieceLength {
			fmt.Printf("Note: using imported torrent piece size %s (calculated %s)\n", formatBytes(importedTorrent.Info.PieceLength), formatBytes(torrentPieceSize))
			torrentPieceSize = importedTorrent.Info.PieceLength
		}
		if importedPieceLength > 0 && metaPieceSize != importedPieceLength {
			fmt.Printf("Note: using imported Metalink piece size %s (calculated %s)\n", formatBytes(importedPieceLength), formatBytes(metaPieceSize))
			metaPieceSize = importedPieceLength
		}
	}

	if CLI.StdinTar {
		fmt.Printf("Reading tar stream, piece size: %s\n", formatBytes(metaPieceSize))
	} else if metaPieceSize == torrentPieceSize {
		fmt.Printf("Total size: %s, piece size: %s, %d files\n", formatBytes(total), formatBytes(metaPieceSize), len(files))
	} else {
		fmt.Printf("Total size: %s, Metalink piece size: %s, torrent piece size: %s, %d files\n", formatBytes(total), formatBytes(metaPieceSize), formatBytes(torrentPieceSize), len(files))
	}

	canReuseTorrent := canReuseTorrentPieces(files, importedTorrent, torrentPieceSize)
	reusePlan := planReuse(files, imported, pathExists)
	if canReuseTorrent && pathExists {
		needSHA256 := CLI.Modify == "" || metaFound
		needSHA1 := CLI.Modify == "" || torFound
		for _, fi := range files {
			reused, ok := reusePlan[fi.RelPath]
			if !ok || !canSkipReuse(fi, reused, needSHA256, needSHA1, canReuseTorrent) {
				// Torrent pieces cover the whole stream. Reusing the imported
				// blob is only safe when every file is skipped (no bytes read),
				// otherwise the per-file hashes would come from fresh reads
				// while the torrent would still describe the old content.
				canReuseTorrent = false
				break
			}
		}
	}

	// Single-pass hashing: both torrent (SHA-1) and per-file (SHA-256)
	mh := NewMultiHasher(metaPieceSize, torrentPieceSize)

	startTime := time.Now()
	var totalBytesProcessed int64

	// One read buffer shared across all files.
	buf := make([]byte, CHUNK_SIZE)

	dropped := make(map[string]bool)
	for _, fi := range files {
		full := CLI.Path
		if isDir {
			full = filepath.Join(CLI.Path, fi.RelPath)
		}

		mh.StartFile(fi.RelPath)

		reused, ok := reusePlan[fi.RelPath]
		if ok {
			needSHA256 := (CLI.Modify == "" || metaFound)
			needSHA1 := (CLI.Modify == "" || torFound)
			// Skip reading only when the imported hashes cover the outputs
			// that will be written.
			if canSkipReuse(fi, reused, needSHA256, needSHA1, canReuseTorrent) {
				status := "hashes"
				if canReuseTorrent {
					status = "all hashes"
				}
				fmt.Printf("  %.1f%%   (reusing %s for %s)\n", progressPercent(totalBytesProcessed, total), status, fi.RelPath)
				mh.SkipFile(fi.RelPath, fi.Size, reused.FileSHA256, reused.SHA256PieceHashes, reused.SHA1PieceHashes)
				totalBytesProcessed += fi.Size
				continue
			}
		}

		if !pathExists {
			log.Printf("Warning: cannot reuse metadata for %s (size %s); dropping file", fi.RelPath, formatBytes(fi.Size))
			dropped[fi.RelPath] = true
			continue
		}

		var f io.ReadCloser
		if CLI.Stdin {
			f = io.NopCloser(os.Stdin)
			full = "standard input"
		} else {
			f, err = os.Open(full)
			if err != nil {
				log.Fatalf("open %s: %v", full, err)
			}
		}

		var fileBytes int64
		for {
			n, err := f.Read(buf)
			if n > 0 {
				if err := mh.Write(buf[:n]); err != nil {
					if closeErr := f.Close(); closeErr != nil {
						log.Fatalf("processing %s: %v (closing file: %v)", full, err, closeErr)
					}
					log.Fatalf("processing %s: %v", full, err)
				}
				totalBytesProcessed += int64(n)
				fileBytes += int64(n)
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				if closeErr := f.Close(); closeErr != nil {
					log.Fatalf("reading %s: %v (closing file: %v)", full, err, closeErr)
				}
				log.Fatalf("reading %s: %v", full, err)
			}
		}
		if err := f.Close(); err != nil {
			log.Fatalf("closing %s: %v", full, err)
		}

		// --size is exact; --size-hint only chooses the piece size and the
		// measured byte count goes into the output metadata.
		if CLI.Stdin && fileBytes != fi.Size {
			if exactSize {
				log.Fatalf("read %d bytes from standard input, but --size is %d; no output written", fileBytes, fi.Size)
			}
			log.Printf("Warning: read %d bytes from standard input, but --size-hint is %d; --size-hint only chooses the piece size and metadata uses the measured size", fileBytes, fi.Size)
		}

		fileResult := mh.EndFile()
		if CLI.Stdin {
			files[0].Size = fileResult.Size
			total = fileResult.Size
		}

		// Calculate and display progress
		elapsed := time.Since(startTime).Seconds()
		rate := float64(totalBytesProcessed) / elapsed / (1024 * 1024)
		progress := progressPercent(totalBytesProcessed, total)
		fmt.Printf("  %.1f%% %.1f MiB/s   %s\n", progress, rate, fi.RelPath)
	}

	if CLI.StdinTar {
		tr := tar.NewReader(os.Stdin)
		seen := make(map[string]bool)
		for {
			hdr, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				log.Fatalf("reading tar: %v", err)
			}
			if !hdr.FileInfo().Mode().IsRegular() {
				continue
			}
			rel, err := tarRelPath(hdr.Name)
			if err != nil {
				log.Fatalf("%v; no output written", err)
			}
			if seen[rel] {
				log.Fatalf("duplicate tar entry %q; no output written", hdr.Name)
			}
			seen[rel] = true

			mh.StartFile(rel)
			var fileBytes int64
			for {
				n, err := tr.Read(buf)
				if n > 0 {
					if err := mh.Write(buf[:n]); err != nil {
						log.Fatalf("processing tar entry %s: %v", rel, err)
					}
					totalBytesProcessed += int64(n)
					fileBytes += int64(n)
				}
				if err == io.EOF {
					break
				}
				if err != nil {
					log.Fatalf("reading tar entry %s: %v", rel, err)
				}
			}
			if fileBytes != hdr.Size {
				log.Fatalf("tar entry %s: read %d bytes, but header size is %d; no output written", rel, fileBytes, hdr.Size)
			}

			fileResult := mh.EndFile()
			files = append(files, FileInfo{RelPath: rel, Size: fileResult.Size})
			total += fileResult.Size

			elapsed := time.Since(startTime).Seconds()
			rate := float64(totalBytesProcessed) / elapsed / (1024 * 1024)
			fmt.Printf("  %.1f MiB/s   %s\n", rate, rel)
		}

		if len(files) == 0 {
			log.Fatalf("no regular files found in tar stream")
		}
		if exactSize && total != sizeEstimate {
			log.Fatalf("tar stream contains %d bytes of file content, but --size is %d; no output written", total, sizeEstimate)
		}
		if !exactSize && total != sizeEstimate {
			log.Printf("Warning: tar stream contains %d bytes of file content, but --size-hint is %d; --size-hint only chooses the piece size and metadata uses the measured sizes", total, sizeEstimate)
		}
		fmt.Printf("Total size: %s, piece size: %s, %d files\n", formatBytes(total), formatBytes(metaPieceSize), len(files))
	}

	if len(dropped) > 0 {
		kept := files[:0]
		for _, fi := range files {
			if !dropped[fi.RelPath] {
				kept = append(kept, fi)
			}
		}
		files = kept
		canReuseTorrent = false
		if torFound {
			log.Printf("Warning: omitting torrent output because %d file(s) could not be reused; the remaining pieces would not match the file layout", len(dropped))
			torFound = false
		}
		if len(files) == 0 {
			log.Fatalf("no files could be reused from %s", CLI.Modify)
		}
		// Recompute the totals so the report only reflects the emitted files.
		// The piece size is not recomputed: under --modify it stays fixed by
		// the imported metadata, to keep the reused piece hashes valid.
		total = 0
		for _, fi := range files {
			total += fi.Size
		}
	}

	if canReuseTorrent {
		fmt.Println("Reusing torrent pieces from the imported torrent")
		mh.SetTorrentPieces([]byte(importedTorrent.Info.Pieces))
	} else {
		mh.Finalize()
	}

	// Final statistics
	elapsed := time.Since(startTime).Seconds()
	avgRate := float64(totalBytesProcessed) / elapsed / (1024 * 1024)
	fmt.Printf("\nCompleted in %.2fs (avg %.2f MiB/s)\n", elapsed, avgRate)

	results := mh.GetResults()
	resultMap := make(map[string]FileHashResult)
	for _, r := range results {
		resultMap[r.RelPath] = r
	}

	var writeTorrent bool
	if CLI.Modify == "" || torFound {
		writeTorrent = true
	}

	// Refuse empty output. A Metalink or torrent with no files is never useful,
	// so do not write one even when the input metadata is empty or a rename
	// removes the last reusable file.
	if len(files) == 0 {
		log.Fatalf("refusing to write empty output: no files to emit")
	}

	// Build MetaLink v4
	meta := Metalink{
		XMLNs:   "urn:ietf:params:xml:ns:metalink",
		Version: "4.0",
	}

	baseName := filepath.Base(CLI.Path)
	torrentName := baseName + ".torrent"
	for _, fi := range files {
		r := resultMap[fi.RelPath]

		metaPieceHashes := make([]MetaPieceHash, len(r.SHA256PieceHashes))
		for i, h := range r.SHA256PieceHashes {
			metaPieceHashes[i] = MetaPieceHash{
				Type:  "sha-256",
				Value: h,
			}
		}

		relPath := filepath.ToSlash(fi.RelPath)
		if isDir {
			relPath = baseName + "/" + filepath.ToSlash(fi.RelPath)
		}

		var urls []MetalinkURL
		for i, m := range CLI.Mirrors {
			u := strings.TrimRight(m, "/") + "/" + escapeURLPath(relPath)
			if !isDir && strings.HasSuffix(m, fi.RelPath) {
				u = m
			}
			urls = append(urls, MetalinkURL{
				Priority: 10 + i,
				Value:    u,
			})
		}

		mf := MetalinkFile{
			Name: relPath,
			Size: r.Size,
			Hash: MetaHash{
				Type:  "sha-256",
				Value: r.FileSHA256,
			},
			URLs: urls,
		}
		// Reference the torrent only when it is written. Under --modify, the
		// torrent can be omitted (Metalink-only import, or dropped files that
		// break the piece layout). A dangling metaurl points clients at a file
		// that never exists.
		if writeTorrent {
			mf.Metaurls = []MetaURL{
				{
					Priority:  1,
					MediaType: "torrent",
					Name:      relPath, // Maps to the file inside the torrent
					Value:     url.PathEscape(torrentName),
				},
			}
		}
		if len(metaPieceHashes) > 0 {
			mf.Pieces = MetaPieces{
				Type:   "sha-256",
				Length: metaPieceSize,
				Hashes: metaPieceHashes,
			}
		}
		meta.Files = append(meta.Files, mf)
	}

	tor := Torrent{
		Announce: CLI.Tracker,
		Info: TorrentInfo{
			PieceLength: torrentPieceSize,
			Pieces:      string(mh.GetTorrentPieces()),
			Name:        baseName,
		},
	}
	if importedTorrent != nil {
		tor.AnnounceList = importedTorrent.AnnounceList
		tor.URLList = importedTorrent.URLList
		tor.Info.Private = importedTorrent.Info.Private
		tor.Info.Source = importedTorrent.Info.Source
		if CLI.Tracker == "https://privtracker.com/metalink/announce" && importedTorrent.Announce != "" {
			tor.Announce = importedTorrent.Announce
		}
	}

	// Add web seeds (mirrors) to torrent
	if len(CLI.Mirrors) > 0 {
		if isDir {
			// For multi-file torrents, mirrors should be base URLs
			// the "url-list" must be a root folder where a client could add the "name" and "path/file"
			tor.URLList = make([]string, len(CLI.Mirrors))
			for i, m := range CLI.Mirrors {
				tor.URLList[i] = strings.TrimRight(m, "/") + "/"
			}
		} else {
			// For single-file torrents, mirrors should be full URLs to the file
			tor.URLList = make([]string, len(CLI.Mirrors))
			for i, m := range CLI.Mirrors {
				if strings.HasSuffix(m, baseName) {
					tor.URLList[i] = m
				} else {
					tor.URLList[i] = strings.TrimRight(m, "/") + "/" + url.PathEscape(baseName)
				}
			}
		}
	}

	if isDir {
		var tFiles []TorrentFileInfo
		for _, fi := range files {
			tFiles = append(tFiles, TorrentFileInfo{
				Length: fi.Size,
				Path:   strings.Split(fi.RelPath, string(os.PathSeparator)),
			})
		}
		tor.Info.Files = tFiles
	} else {
		tor.Info.Length = files[0].Size
	}

	outDir := CLI.OutDir
	if outDir == "" {
		outDir = filepath.Dir(CLI.Path)
		if outDir == "" {
			outDir = "."
		}
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		log.Fatalf("creating outdir: %v", err)
	}

	var generated []string
	if writeTorrent {
		torPath := filepath.Join(outDir, torrentName)
		if err := writeTorrentFile(torPath, tor); err != nil {
			log.Fatalf("write torrent: %v", err)
		}
		generated = append(generated, torPath)
	}

	if CLI.Modify == "" || metaFound {
		metaPath := filepath.Join(outDir, baseName+".meta4")
		if err := writeMetaFile(metaPath, meta); err != nil {
			log.Fatalf("write meta4: %v", err)
		}

		if CLI.Sign != "" {
			sig, err := pgpDetachedArmorSign(metaPath, CLI.Sign)
			if err != nil {
				log.Fatalf("pgp sign failed: %v", err)
			}
			meta.Signature = &MetaSignature{
				Mediatype: "application/pgp-signature",
				Value:     sig,
			}
			if err := writeMetaFile(metaPath, meta); err != nil {
				log.Fatalf("write meta4 with signature: %v", err)
			}
		}
		generated = append(generated, metaPath)
	}

	if len(generated) > 0 {
		fmt.Printf("\nGenerated:\n%s\n", strings.Join(generated, "\n"))
	}
}

func writeTorrentFile(path string, t Torrent) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := bencode.Marshal(f, t); err != nil {
		return errors.Join(err, f.Close())
	}
	return f.Close()
}

func writeMetaFile(path string, m Metalink) error {
	out, err := xml.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	out = append([]byte(xml.Header), out...)
	return os.WriteFile(path, out, 0o644)
}

func pgpDetachedArmorSign(filePath string, keyname string) (string, error) {
	args := []string{"--local-user", keyname, "--armor", "--detach-sign", "--output", "-", filePath}

	cmd := exec.Command("gpg", args...)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("gpg failed: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

func escapeURLPath(p string) string {
	segments := strings.Split(p, "/")
	for i, s := range segments {
		segments[i] = url.PathEscape(s)
	}
	return strings.Join(segments, "/")
}
