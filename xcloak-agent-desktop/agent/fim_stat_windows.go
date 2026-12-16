package agent

import "os"

func openFIMFile(path string) (*os.File, error) { return os.Open(path) }

func fimFileOwner(info os.FileInfo) (int64, int64) { return 0, 0 }
