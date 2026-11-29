package server

import (
	"io"
	"log"
)

// logIgnoredErr records failures of secondary operations whose caller can continue.
func logIgnoredErr(op string, err error) {
	if err != nil {
		log.Printf("[server] %s: %v", op, err)
	}
}

func closeQuietly(c io.Closer, name string) {
	logIgnoredErr("close "+name, c.Close())
}
