package airplay

import (
	"fmt"
	"strconv"
	"strings"
)

// Safe-area handling (SafeArea.kt). Margins are stored per activity
// resolution as "left,top,right,bottom" percent strings and converted to
// display-space insets with even alignment.

// SafeRect holds percentage margins in 0..40 per edge.
type SafeRect struct {
	Left, Top, Right, Bottom int
}

// ClampTo validates and clamps margins to 0..40%.
func (r SafeRect) ClampTo() SafeRect {
	clamp := func(v int) int {
		if v < 0 {
			return 0
		}
		if v > 40 {
			return 40
		}
		return v
	}
	return SafeRect{clamp(r.Left), clamp(r.Top), clamp(r.Right), clamp(r.Bottom)}
}

// Encode produces the "l,t,r,b" string.
func (r SafeRect) Encode() string {
	c := r.ClampTo()
	return fmt.Sprintf("%d,%d,%d,%d", c.Left, c.Top, c.Right, c.Bottom)
}

// ParseSafeRect decodes "l,t,r,b" (SafeAreaCodec).
func ParseSafeRect(s string) (SafeRect, error) {
	parts := strings.Split(s, ",")
	if len(parts) != 4 {
		return SafeRect{}, fmt.Errorf("safe area: expected 4 values in %q", s)
	}
	vals := make([]int, 4)
	for i, p := range parts {
		v, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil {
			return SafeRect{}, fmt.Errorf("safe area: bad value %q", p)
		}
		vals[i] = v
	}
	return SafeRect{vals[0], vals[1], vals[2], vals[3]}, nil
}

// ToInsets converts percentage margins into display-space pixel insets with
// even alignment (AirPlaySafeArea.toInsets).
func (r SafeRect) ToInsets(display Display) Insets {
	even := func(v int) int {
		if v < 0 {
			v = 0
		}
		return v - v%2
	}
	return Insets{
		Left:   even(display.WidthPixels * r.ClampTo().Left / 100),
		Top:    even(display.HeightPixels * r.ClampTo().Top / 100),
		Right:  even(display.WidthPixels * r.ClampTo().Right / 100),
		Bottom: even(display.HeightPixels * r.ClampTo().Bottom / 100),
	}
}

// SafeAreaKey is the persistence key format "safe_area_<w>x<h>".
func SafeAreaKey(width, height int) string {
	return fmt.Sprintf("safe_area_%dx%d", width, height)
}

// ParseSafeAreaKey extracts the resolution from a persistence key.
func ParseSafeAreaKey(key string) (width, height int, ok bool) {
	if !strings.HasPrefix(key, "safe_area_") {
		return 0, 0, false
	}
	rest := strings.TrimPrefix(key, "safe_area_")
	parts := strings.SplitN(rest, "x", 2)
	if len(parts) != 2 {
		return 0, 0, false
	}
	w, err1 := strconv.Atoi(parts[0])
	h, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || w <= 0 || h <= 0 {
		return 0, 0, false
	}
	return w, h, true
}
