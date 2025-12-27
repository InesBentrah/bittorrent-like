package main

import (
	"bufio"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"time"
)

func main() {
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
		log.Fatal(err)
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
		log.Println("Nexiste pas ")
	} else {
		log.Println("ESIXTE : ", value)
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
		log.Println("Nexiste pas ")
	} else {
		log.Println("ESIXTE : ", value)
	}

	ch := make(chan []byte, 3)
	go func() {
		t := []byte{1, 2, 3, 4}
		ch <- t
		t = []byte{1, 2, 3, 4, 5, 6, 7, 1, 2, 3, 4, 5, 6, 7, 1, 2, 3, 4, 5, 6, 7,
			1, 2, 3, 4, 5, 6, 7, 1, 2, 3, 4, 5, 6, 7, 1, 2, 3, 4, 5, 6, 7, 1, 2, 3, 4, 5, 6, 7}
		ch <- t

		t = []byte{1, 2, 3}
		ch <- t

	}()

	fmt.Println(<-ch)
	fmt.Println(<-ch)
	fmt.Println(<-ch)

	log.Println("time")
	select {
	case ms1 := <-ch:
		log.Println("recu msg ", ms1)
	case <-time.After(2 * time.Second):
		log.Println("time out ")
	}

}
