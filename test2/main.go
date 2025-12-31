package main

import "fmt"

func main() {
	/*files, err := os.ReadDir("../uploads")
	if err != nil {
		log.Fatal(err)
	}
	*/
	var stack []int = []int{1}
	stack = stack[1:]
	fmt.Println(len(stack))

}
