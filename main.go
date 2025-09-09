package main

import (
	"fmt"
	"log"
	"os"
	"os/exec"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

func main() {
	if os.Geteuid() != 0 {
		log.Fatal("must run as root")
	}

	spec, err := ebpf.LoadCollectionSpec("cgroup_filter.o")
	if err != nil {
		log.Fatalf("failed to load eBPF spec: %v", err)
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		log.Fatalf("failed to load eBPF collection: %v", err)
	}
	defer coll.Close()

	prog := coll.Programs["cgroup_firewall"]
	if prog == nil {
		log.Fatalf("program cgroup_firewall not found")
	}

	procMap := coll.Maps["proc_map"]
	if procMap == nil {
		log.Fatalf("proc_map not found")
	}

	key := uint32(0)
	procName := [16]byte{}
	copy(procName[:], []byte("myprocess")) // Change to your process name
	if err := procMap.Put(key, procName); err != nil {
		log.Fatalf("failed to set process name: %v", err)
	}

	portMap := coll.Maps["port_map"]
	if portMap == nil {
		log.Fatalf("port_map not found")
	}

	var allowedPort uint16 = 4040
	if err := portMap.Put(key, allowedPort); err != nil {
		log.Fatalf("failed to set port: %v", err)
	}

	cgroupPath := "/sys/fs/cgroup/unified/test_cg"
	if err := os.MkdirAll(cgroupPath, 0755); err != nil {
		log.Fatalf("failed to create cgroup: %v", err)
	}

	lnk, err := link.AttachCgroup(link.CgroupOptions{
		Path:    cgroupPath,
		Attach:  ebpf.AttachCGroupInetIngress,
		Program: prog,
	})
	if err != nil {
		log.Fatalf("failed to attach program to cgroup: %v", err)
	}
	defer lnk.Close()

	fmt.Println("eBPF cgroup/skb program loaded successfully!")

	targetPID := "1234"
	cmd := exec.Command("bash", "-c", fmt.Sprintf("echo %s > %s/cgroup.procs", targetPID, cgroupPath))
	if err := cmd.Run(); err != nil {
		log.Fatalf("failed to move process into cgroup: %v", err)
	}

	fmt.Printf("Process %s added to cgroup for filtering\n", targetPID)

	select {}
}
