package console

import (
	"strconv"
	"strings"
)

// Charts are inline SVG drawn on the server: no script, no image request
// (the CSP allows neither). Every number is computed here and every label
// goes through html/template, which escapes it in the SVG text and title
// elements like any other text. Colours come from console.css classes,
// never from style attributes (the CSP refuses inline style).

// sparkline is a line over a series of millisecond values.
type sparkline struct {
	Label    string // accessible name, also shown as <title>
	Width    int
	Height   int
	Points   string // "x,y x,y ..." from numbers only
	LastX    int
	LastY    int
	Baseline int
}

const (
	sparkWidth  = 480
	sparkHeight = 64
	sparkPad    = 4
)

// newSparkline returns nil when there are fewer than two values.
func newSparkline(label string, values []int64) *sparkline {
	if len(values) < 2 {
		return nil
	}
	var top int64 = 1
	for _, v := range values {
		top = max(top, v)
	}
	inner := sparkHeight - 2*sparkPad
	step := float64(sparkWidth-2*sparkPad) / float64(len(values)-1)
	var b strings.Builder
	s := &sparkline{Label: label, Width: sparkWidth, Height: sparkHeight, Baseline: sparkHeight - sparkPad}
	for i, v := range values {
		x := sparkPad + int(float64(i)*step+0.5)
		y := sparkHeight - sparkPad - int(float64(max(v, 0))*float64(inner)/float64(top)+0.5)
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(strconv.Itoa(x))
		b.WriteByte(',')
		b.WriteString(strconv.Itoa(y))
		s.LastX, s.LastY = x, y
	}
	s.Points = b.String()
	return s
}

// barChart is a horizontal bar per labelled count.
type barChart struct {
	Label  string
	Width  int
	Height int
	Bars   []bar
}

type bar struct {
	Label  string
	Value  string
	Class  string // "", "ok", "warn", "bad"
	Y      int
	TextY  int
	X      int
	W      int
	TrackW int
	ValueX int
}

const (
	barRow    = 26
	barHeight = 16
	barLabelW = 190
	barWidth  = 560
)

type barInput struct {
	Label string
	Value uint64
	Class string
}

// newBarChart returns nil when there is nothing to draw.
func newBarChart(label string, in []barInput) *barChart {
	if len(in) == 0 {
		return nil
	}
	var top uint64 = 1
	for _, b := range in {
		top = max(top, b.Value)
	}
	track := barWidth - barLabelW - 60
	c := &barChart{Label: label, Width: barWidth, Height: len(in)*barRow + 4}
	for i, b := range in {
		w := int(float64(b.Value) * float64(track) / float64(top))
		if b.Value > 0 {
			w = max(w, 2)
		}
		y := i*barRow + 4
		c.Bars = append(c.Bars, bar{
			Label: b.Label, Value: strconv.FormatUint(b.Value, 10), Class: b.Class,
			Y: y, TextY: y + barHeight - 4, X: barLabelW, W: w, TrackW: track, ValueX: barLabelW + track + 8,
		})
	}
	return c
}
