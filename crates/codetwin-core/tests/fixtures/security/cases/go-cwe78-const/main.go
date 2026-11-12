package main

import "os/exec"

func handler() {
	exec.Command("ls", "-la")
}
