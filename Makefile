.PHONY : all test clean

all :
	go run .

terminal : 
	go run . -terminal

graphic :
	go run . -graphic
	
test : 
	go test ./test -v

test-confidentiality :
	go test ./test/confidentiality_test.go -v

test-datagram :
	go test ./test/datagram_test.go -v

test-tree :
	go test ./test/tree_test.go -v

clean :
	go clean