package airplay

import (
	"strconv"

	"wheelplay-go/internal/bplist"
)

// /info response builder (AirPlayInfoPlist.kt). Keys are written in the same
// insertion order as the Kotlin encoder.

const (
	carplayFeatures        = uint64(0x615653aee2)
	carplayFeaturesNoAudio = carplayFeatures &^ uint64(0x10004540a00)
	displayFeatureKnobs    = 0x02
	displayFeatureTouch    = 0x08
)

// Feature constants for resource entries.
const (
	resourceScreen = 1
	resourceAudio  = 2
)

// BuildInfoPlist produces the bplist body for GET /info.
func BuildInfoPlist(cfg *Config) ([]byte, error) {
	d := bplist.NewDict()
	d.Set("sourceVersion", cfg.SourceVersion)
	d.Set("features", carplayFeaturesNoAudio)
	d.Set("statusFlags", uint64(4))
	d.Set("model", cfg.Model)
	d.Set("manufacturer", cfg.Manufacturer)
	d.Set("deviceID", cfg.DeviceID)
	d.Set("bluetoothIDs", []any{cfg.BtMac})
	d.Set("name", cfg.DeviceName)
	d.Set("rightHandDrive", cfg.RightHandDrive)
	d.Set("keepAliveLowPower", false)
	d.Set("keepAliveSendStatsAsBody", false)
	d.Set("modes", buildModes())
	d.Set("extendedFeatures", []any{"vocoderInfo", "enhancedRequestCarUI"})

	displays := []any{buildDisplay(&cfg.Main)}
	if cfg.Cluster != nil {
		displays = append(displays, buildDisplay(cfg.Cluster))
	}
	d.Set("displays", displays)
	d.Set("hidDevices", buildHidDevices(cfg))
	if cfg.Hevc {
		d.Set("hevcInfo", bplist.NewDict())
	}
	return bplist.Encode(d)
}

func buildModes() *bplist.Dict {
	resources := []any{}
	for _, id := range []int{resourceScreen, resourceAudio} {
		r := bplist.NewDict()
		r.Set("resourceID", uint64(id))
		r.Set("transferType", uint64(1))
		r.Set("transferPriority", uint64(100))
		r.Set("takeConstraint", uint64(100))
		r.Set("borrowConstraint", uint64(100))
		r.Set("unborrowConstraint", uint64(100))
		resources = append(resources, r)
	}
	appStates := []any{}
	as2 := bplist.NewDict()
	as2.Set("appStateID", uint64(2))
	as2.Set("state", false)
	as1 := bplist.NewDict()
	as1.Set("appStateID", uint64(1))
	as1.Set("speechMode", int64(-1))
	as3 := bplist.NewDict()
	as3.Set("appStateID", uint64(3))
	as3.Set("state", false)
	appStates = append(appStates, as2, as1, as3)
	modes := bplist.NewDict()
	modes.Set("resources", resources)
	modes.Set("appStates", appStates)
	return modes
}

func buildDisplay(d *Display) *bplist.Dict {
	e := bplist.NewDict()
	e.Set("uuid", d.UUID)
	e.Set("type", uint64(d.Type))
	e.Set("maxFPS", uint64(SanitizeFps(d.MaxFPS)))
	e.Set("widthPixels", uint64(d.WidthPixels))
	e.Set("heightPixels", uint64(d.HeightPixels))
	e.Set("widthPhysical", uint64(SanitizePhysicalMM(d.WidthPhysicalMM)))
	e.Set("heightPhysical", uint64(SanitizePhysicalMM(d.HeightPhysicalMM)))
	e.Set("features", uint64(displayFeatureTouch|displayFeatureKnobs))
	e.Set("primaryInputDevice", uint64(1))
	e.Set("viewAreas", []any{buildViewArea(d)})
	e.Set("initialViewArea", uint64(0))
	if d.InitialURL != "" {
		e.Set("initialURL", d.InitialURL)
	}
	return e
}

func buildViewArea(d *Display) *bplist.Dict {
	area := bplist.NewDict()
	w := d.WidthPixels - d.SafeArea.Left - d.SafeArea.Right
	h := d.HeightPixels - d.SafeArea.Top - d.SafeArea.Bottom
	area.Set("widthPixels", uint64(w))
	area.Set("heightPixels", uint64(h))
	area.Set("originXPixels", uint64(d.SafeArea.Left))
	area.Set("originYPixels", uint64(d.SafeArea.Top))
	safe := bplist.NewDict()
	safe.Set("widthPixels", uint64(w))
	safe.Set("heightPixels", uint64(h))
	safe.Set("originXPixels", uint64(d.SafeArea.Left))
	safe.Set("originYPixels", uint64(d.SafeArea.Top))
	safe.Set("drawUIOutsideSafeArea", d.DrawOutside)
	area.Set("safeArea", safe)
	return area
}

// HID device UIDs (AirPlayHid.kt).
const (
	TouchHidUID     = uint64(0x2a2a2a2a)
	KnobHidUID      = uint64(0x2a2a2a2b)
	MediaHidUID     = uint64(0x2a2a2a2c)
	TelephonyHidUID = uint64(0x2a2a2a2d)
)

func buildHidDevices(cfg *Config) []any {
	dev := func(uid uint64, name, displayUUID string, descriptor []byte) *bplist.Dict {
		e := bplist.NewDict()
		e.Set("hidProductID", uint64(1))
		e.Set("hidVendorID", uint64(2))
		e.Set("hidCountryCode", uint64(0))
		e.Set("uuid", fmtHexUID(uid))
		e.Set("name", name)
		e.Set("displayUUID", displayUUID)
		e.Set("hidDescriptor", descriptor)
		return e
	}
	main := cfg.Main.UUID
	return []any{
		dev(TouchHidUID, "Touch", main, MultitouchDescriptor(cfg.Main.WidthPixels, cfg.Main.HeightPixels)),
		dev(KnobHidUID, "Knob", main, KnobDescriptor()),
		dev(MediaHidUID, "Media", main, MediaDescriptor()),
		dev(TelephonyHidUID, "Telephony", main, TelephonyDescriptor()),
	}
}

func fmtHexUID(uid uint64) string {
	return strconv.FormatUint(uid, 16)
}
