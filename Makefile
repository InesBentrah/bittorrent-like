.PHONY : all test clean

all :
	go run .
	
test : 
	go test ./test -v

clean :
	go clean