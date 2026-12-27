//go:build !unix

package trajectdb

import "os"

func targetOwnedByOtherUser(_ os.FileInfo) bool {
	return false
}

func fileOwnerDiffers(_, _ os.FileInfo) bool {
	return false
}
