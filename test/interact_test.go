package test

import (
	"bufio"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"testing"
)

func Test1(t *testing.T) {
	addr, err := net.ResolveUDPAddr("udp", "80.215.197.55:11237")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(addr.IP, "  port ", addr.Port)
	scan := bufio.NewScanner(os.Stdin)

	scan.Scan()
	number, err := strconv.Atoi(scan.Text())
	// error possible out of range ,
	if err != nil {
		t.Errorf("Error while converting the string to int... : %v", err)
	}
	fmt.Println(number)

	for i := range 30 {
		fmt.Println(i)
	}

	list := make(map[string]int)
	list["A"] = 1
	list["B"] = 2
	for i, item := range list {
		fmt.Println(i, item)
	}
	value, ok := list["C"]
	if !ok {
		log.Println("N'existe pas ")
	} else {
		log.Println("EXISTE : ", value)
	}
	value, ok = list["A"]
	if !ok {
		log.Println("Nexiste pas ")
	} else {
		log.Println("ESIXTE : ", value)
	}
	delete(list, "A")

	value, ok = list["A"]
	if !ok {
		log.Println("N'existe pas ")
	} else {
		log.Println("EXISTE : ", value)
	}

}
