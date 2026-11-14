// jade:ring local

package evidenceindex

import (
	"strings"
	"testing"
	"time"
)

func TestDeepShapesAreLinear(t *testing.T) {
	shapes := map[string]string{
		"objects": strings.Repeat(`{"a":`, 10000) + "1" + strings.Repeat("}", 10000),
		"arrays":  strings.Repeat("[1,", 9999) + "1" + strings.Repeat("]", 9999),
		"mixed":   strings.Repeat(`{"a":[`, 5000) + "1" + strings.Repeat("]}", 5000),
		"dupkeys": "{" + strings.Repeat(`"a":1,`, 100000) + `"a":2}`,
	}
	for name, s := range shapes {
		start := time.Now()
		check(t, []byte(s))
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s took %v", name, d)
		}
	}
}
