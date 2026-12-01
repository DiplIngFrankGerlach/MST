# Example Makefile for MST
#
# 

VPATH:=./aes

CFLAGS= -g -Wall -lstd
#For production: CFLAGS= -O2 -Wall
GPP_FLAGS = -g -Wall

OBJECTS = ./aes/aes.o SampleAndTesting.o UnitTest.o GeneralUtil.o

OBJECTS_EXAMPLE = aes.o Example1.o


aes.c:aes.h

SampleAndTesting:$(OBJECTS)
	g++ $(GPP_FLAGS) -I./aes -o $@ $(OBJECTS)

UnitTest.o:Protocol.h RandomSource.h TCPUtil.h UnitTest.h Util.h GeneralUtil.h DaviesMeyerHash.h

%.o: %.c
#	g++ $(GPP_FLAGS) -I./aes -c -o $@ $< 
	gcc $(CFLAGS) -I./aes -c  $< -o $@ 

%.o: %.cpp
	g++ $(GPP_FLAGS) -I./aes -c -o $@ $< 

all: $(OBJECTS)
	g++ $(OBJECTS) -o MSTTesting

Example1: $(OBJECTS_EXAMPLE)
	g++ $(OBJECTS_EXAMPLE) -o Example1 

clean:
	rm $(OBJECTS) MSTTesting
