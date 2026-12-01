/*********************************************************************************
* Minimal Secure Transport Library
*
* Free for non-Commercial Use. Commercial Use requires a license from the author.
*
* Copyright (C) 2017 Frank Gerlach, frankgerlach.tai@gmx.de
*
**********************************************************************************/



/* Test Code for the Hash-MAC function and the AuthPlaintext PDU */

#include <assert.h>
#include <cstring>
#include <iostream>
#include "DaviesMeyerHash.h"
#include "Protocol.h"
#include "UnitTest.h"

using namespace std;


int main()
{
   char plaintext[32+1+32];  //Payload, Nullchar and Hash Nonce

   strcpy(plaintext,"0123456789012345678901234567890");

   uint8_t hash[32];   
   DM_Hash dmHasher;
   dmHasher.hash((uint8_t*) plaintext,32,hash);

   Util::dumpHex(hash,32); 

   char testInput[100];
   strcpy(testInput,"helloWorld");



   uint8_t* authPlaintext(NULL);
   uint32_t length(0);
   int laengeTI = strlen(testInput);
   Util::dumpHex((uint8_t*)testInput,laengeTI);
   MST_Hash mstHash;
   if(mstHash.createAuthPlaintext( (uint8_t*)testInput,laengeTI+1,&authPlaintext,&length) )
   {
      Util::dumpHex(authPlaintext,length);
   }
   else cout << "failure 1" << endl;

   uint8_t* plaintextBack;  
   uint32_t lengthPT;
   if( mstHash.checkAndExtractPlaintext(authPlaintext, length,&plaintextBack,&lengthPT) )
   {
      cout << ((char*)plaintext) << endl; 
   }
   else cout << "failure check" << endl;

   unitTestSuite(); 
  
}
