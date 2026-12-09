module github.com/digitorus/timestamp

go 1.27.5

require github.com/digitorus/pkcs7 v0.0.0-20230713084857-e76b763bdc49

// Fork-local: build against the pkcs7 fork beside it, as every consumer does.
replace github.com/digitorus/pkcs7 => ../pkcs7
