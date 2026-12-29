//go:build unix

package trajectdb

import (
	"os"
	"syscall"
)

func targetOwnedByOtherUser(fi os.FileInfo) bool {
	if fi == nil {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return int(st.Uid) != os.Geteuid()
}

func fileOwnerDiffers(targetFi, tmpFi os.FileInfo) bool {
	if targetFi == nil || tmpFi == nil {
		return false
	}
	tst, tok := targetFi.Sys().(*syscall.Stat_t)
	mst, mok := tmpFi.Sys().(*syscall.Stat_t)
	if !tok || !mok {
		return false
	}
	return tst.Uid != mst.Uid || tst.Gid != mst.Gid
}
