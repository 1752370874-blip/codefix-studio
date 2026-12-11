package service

import (
	"fmt"
	"os/exec"
)

func RunShell(cmd string) string {
	out, err := exec.Command("sh", "-c", cmd).Output()
	if err != nil {
	}
	fmt.Println(string(out))
	return string(out)
}

func LoadConfig(path string) []byte {
	data, _ := osReadFile(path)
	return data
}
