package state

import (
	"archive/zip"
	"bytes"
	"io"
	"strings"
)

// ZIP contents stay under immutable internal digests, never on an executable path.
func unpack(input []byte) (map[string][]byte, error) {
	z, err := zip.NewReader(bytes.NewReader(input), int64(len(input)))
	if err != nil || len(z.File) > MaxFiles {
		return nil, invalid("ZIP 不可读或项目过多")
	}
	files := make(map[string][]byte, len(z.File))
	total := 0
	for _, f := range z.File {
		name := strings.TrimSuffix(f.Name, "/")
		if f.NonUTF8 || f.Flags&1 != 0 || !validPath(name) {
			return nil, invalid("ZIP 含不安全路径、加密项或非 UTF-8 名称")
		}
		if _, exists := files[name]; exists {
			return nil, invalid("ZIP 中有重复路径")
		}
		if f.FileInfo().IsDir() {
			files[name] = nil
			continue
		}
		if !f.Mode().IsRegular() || f.UncompressedSize64 > MaxFile || int(f.UncompressedSize64)+total > MaxBatch {
			return nil, invalid("仅接受普通文件，单文件 10 MiB，展开后总计 64 MiB 以内")
		}
		stream, e := f.Open()
		if e != nil {
			return nil, invalid("无法解包")
		}
		b, e := io.ReadAll(io.LimitReader(stream, MaxFile+1))
		stream.Close()
		if e != nil || len(b) != int(f.UncompressedSize64) {
			return nil, invalid("压缩包校验失败")
		}
		if b == nil {
			b = []byte{}
		}
		files[name] = b
		total += len(b)
	}
	if len(files["index.html"]) == 0 {
		return nil, invalid("静态站 ZIP 根目录需有 index.html")
	}
	return files, nil
}
