package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"agent_ssh/internal/platform"
	"agent_ssh/internal/tunnel"

	"charm.land/lipgloss/v2"
	"github.com/briandowns/spinner"
	"github.com/charmbracelet/colorprofile"
	"github.com/charmbracelet/x/ansi"
	"golang.org/x/term"
)

// The terminal's own 16 colors suit its theme, whatever the background is.
var (
	good   = lipgloss.NewStyle().Foreground(lipgloss.Green)
	busy   = lipgloss.NewStyle().Foreground(lipgloss.Cyan)
	warn   = lipgloss.NewStyle().Foreground(lipgloss.Yellow)
	bad    = lipgloss.NewStyle().Foreground(lipgloss.Red).Bold(true)
	bold   = lipgloss.NewStyle().Bold(true)
	faint  = lipgloss.NewStyle().Faint(true)
	indent = lipgloss.NewStyle().PaddingLeft(2)
	label  = faint.Width(14).PaddingLeft(2)
	usage  = busy.Width(30).PaddingLeft(2)
)

type glyphs struct {
	dot, arrow, ellipsis string
	frames               []string // of the spinner
}

var (
	unicodeGlyphs = glyphs{"●", "›", "…", spinner.CharSets[14]}
	asciiGlyphs   = glyphs{"*", ">", "...", spinner.CharSets[9]}
)

// display tells a person how the connection gets on. Without a terminal it is
// plain: single ASCII lines for scripts and logs, as a pipe on Windows is read
// in a legacy code page.
type display struct {
	out     io.Writer
	rich    bool
	glyphs  glyphs
	began   time.Time
	spinner *spinner.Spinner
	// The spinner's text before and after the time; its lock guards them.
	waiting, trouble string
	again            bool // after a lost connection
}

func newDisplay() *display {
	d := &display{out: consoleOutput, began: time.Now()}
	if profile, ok := terminalProfile(os.Stdout); ok {
		d.rich, d.out, d.glyphs = true, &colorprofile.Writer{Forward: consoleOutput, Profile: profile}, terminalGlyphs()
	}
	return d
}

// terminalProfile returns the colors that f shows, if it is a terminal that
// understands control sequences. It respects NO_COLOR.
func terminalProfile(f *os.File) (colorprofile.Profile, bool) {
	if !term.IsTerminal(int(f.Fd())) {
		return colorprofile.NoTTY, false
	}
	profile := colorprofile.Detect(f, os.Environ())
	if profile <= colorprofile.NoTTY {
		return profile, false
	}
	lipgloss.EnableLegacyWindowsANSI(f)
	return profile, true
}

func terminalGlyphs() glyphs {
	if runtime.GOOS == "windows" {
		g := unicodeGlyphs
		if os.Getenv("WT_SESSION") == "" { // the old console's fonts lack Braille
			g.frames = asciiGlyphs.frames
		}
		return g
	}
	locale := ""
	for _, name := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if locale = os.Getenv(name); locale != "" {
			break
		}
	}
	if locale = strings.ToLower(locale); strings.Contains(locale, "utf-8") || strings.Contains(locale, "utf8") {
		return unicodeGlyphs
	}
	return asciiGlyphs
}

// wait shows that the tunnel is connecting, until the next message or stop.
func (d *display) wait(c tunnel.Config, s Status) {
	if !d.rich {
		return
	}
	text := "Connecting to " + c.Destination
	if d.again {
		text = "Reconnecting to " + c.Destination
	}
	if way := c.FallbackWay(); way != "" {
		text += " with a PTY " + way
	}
	trouble := ""
	if s.Attempt > 1 {
		trouble = fmt.Sprintf("  attempt %d", s.Attempt)
		if reason := shortReason(s.LastError); reason != "" {
			trouble += ": " + reason
		}
	}
	if d.spinner == nil {
		d.waiting, d.trouble = text, trouble
		d.spinner = spinner.New(d.glyphs.frames, 100*time.Millisecond, spinner.WithWriter(d.out), spinner.WithColor("cyan"))
		// Plain text, as the spinner erases one column for each character.
		d.spinner.PreUpdate = func(s *spinner.Spinner) { s.Suffix = d.waitingLine() }
		d.spinner.Start()
		return
	}
	d.spinner.Lock()
	d.waiting, d.trouble = text, trouble
	d.spinner.Unlock()
}

// waitingLine never fills the last column: a wrapped line could not be erased.
func (d *display) waitingLine() string {
	line := " " + d.waiting + "  " + time.Since(d.began).Truncate(time.Second).String() + d.trouble
	if width, _, err := term.GetSize(int(os.Stdout.Fd())); err == nil && width > 4 {
		line = lipgloss.NewStyle().MaxWidth(width - 2).Render(line)
	}
	return line
}

func (d *display) stop() {
	if d.spinner != nil {
		d.spinner.Stop()
		d.spinner = nil
	}
}

// notice prints a message for good, with its reason.
func (d *display) notice(style lipgloss.Style, message, reason string) {
	if !d.rich {
		reason = strings.Join(strings.Fields(reason), " ")
		if reason != "" {
			message += " (" + reason + ")"
		}
		fmt.Fprintln(d.out, "assh: "+message)
		return
	}
	d.stop()
	if head, rest, ok := strings.Cut(message, " ("); ok && reason == "" {
		message, reason = head, strings.TrimSuffix(rest, ")")
	}
	fmt.Fprintln(d.out, style.Render(d.glyphs.dot)+" "+upperFirst(message))
	if reason = shortReason(reason); reason != "" {
		fmt.Fprintln(d.out, indent.Render(faint.Render(reason)))
	}
}

// shortReason is an attempt's error without the exit status of every failed ssh.
func shortReason(message string) string {
	message = strings.TrimPrefix(strings.TrimPrefix(message, "exit status 255: "), "exit status 0xffffffff: ")
	lines := strings.FieldsFunc(message, func(r rune) bool { return r == '\r' || r == '\n' })
	return strings.TrimRight(strings.Join(lines, "; "), ":;. ")
}

// connected reports the tunnel of a start or login. A login already has the
// tools in its shell, so it needs no command for other sessions.
func (d *display) connected(s Status, c tunnel.Config, login bool) {
	d.stop()
	if !d.rich {
		d.plainStatus(s)
		return
	}
	took := time.Since(d.began).Round(100 * time.Millisecond)
	d.headline(good, fmt.Sprintf("Connected in %s", took))
	if login {
		s.RelayCommand = ""
	}
	d.details(s, c.JumpHosts())
	if login {
		d.opening()
	}
}

// opening is the last that is seen until the relay's shell is ready.
func (d *display) opening() {
	fmt.Fprintln(d.out, "\n"+faint.Render("Opening a shell on the relay"+d.glyphs.ellipsis)+"\n")
}

// lost reports that a login has lost its connection, or got none. The program
// that ran in it could not leave the terminal in order, so that is done here.
func (d *display) lost(reason string) {
	d.stop()
	d.again, d.began = true, time.Now()
	if tunnel.Unconnected(reason) {
		d.notice(warn, "the login got no connection; trying again (Ctrl+C to quit)", reason)
		return
	}
	if d.rich {
		_, height, err := term.GetSize(int(os.Stdout.Fd()))
		if err != nil || height < 1 {
			height = 50
		}
		platform.WithTerminalInput(func() { _, _ = io.WriteString(consoleOutput, resetTerminal(height)) })
	}
	d.notice(warn, "connection lost; connecting and logging in again (Ctrl+C to quit)", reason)
}

// resetTerminal ends whatever a full-screen program has turned on, starting
// with a control sequence that may be incomplete, and clears the screen. The
// text on the main screen moves to the scrollback.
func resetTerminal(height int) string {
	keyboard := ansi.KittyKeyboard(0, 1) // each of the two screens has its own state
	return "\x18\x1b\\" +                // CAN and ST
		ansi.ResetModeSynchronizedOutput + keyboard + ansi.ResetModeAltScreenSaveCursor + keyboard + ansi.ResetModifyOtherKeys +
		"\x1b[!p\x1b[r\x1b[?6l\x1b[4l" + // DECSTR, which not all know; margins, origin and insert mode
		ansi.ResetMode(ansi.ModeMouseNormal, ansi.ModeMouseHighlight, ansi.ModeMouseButtonEvent, ansi.ModeMouseAnyEvent,
			ansi.DECMode(1005), ansi.ModeMouseExtSgr, ansi.ModeMouseExtUrxvt, ansi.ModeMouseExtSgrPixel) +
		ansi.ResetModeFocusEvent + ansi.ResetModeBracketedPaste + ansi.ResetModeCursorKeys + ansi.KeypadNumericMode +
		ansi.SetModeTextCursorEnable + ansi.SetModeAutoWrap + ansi.SetCursorStyle(0) + ansi.ResetStyle + "\x1b(B\x0f" + // ASCII
		ansi.CursorPosition(1, height) + strings.Repeat("\n", height) + ansi.CursorHomePosition + ansi.EraseScreenBelow
}

// connectedAgain comes before the login that follows a lost one.
func (d *display) connectedAgain(s Status) {
	d.stop()
	took := time.Since(d.began).Round(100 * time.Millisecond)
	if !d.rich {
		fmt.Fprintf(d.out, "assh: connected again after %s\n", took)
		return
	}
	d.headline(good, fmt.Sprintf("Connected again after %s", took))
	d.details(Status{Fallback: s.Fallback}, nil)
	d.opening()
}

func (d *display) status(s Status) {
	if !d.rich {
		d.plainStatus(s)
		return
	}
	style := warn
	switch s.Phase {
	case "online":
		style = good
	case "stopped":
		style = faint
	}
	d.headline(style, upperFirst(s.Phase))
	d.details(s, nil)
}

func (d *display) headline(style lipgloss.Style, text string) {
	fmt.Fprintln(d.out, style.Render(d.glyphs.dot)+" "+bold.Render(text))
}

func (d *display) details(s Status, jumps []string) {
	row := func(name, value string) {
		if value != "" {
			fmt.Fprintln(d.out, label.Render(name)+value)
		}
	}
	row("Relay", s.Destination)
	if len(jumps) > 0 {
		row("Through", strings.Join(jumps, " "+d.glyphs.arrow+" "))
	}
	if way := (tunnel.Config{Fallback: s.Fallback}).FallbackWay(); way != "" {
		row("Mode", "PTY "+way)
	}
	if _, port, ok := strings.Cut(s.RemoteAddress, ":"); ok {
		row("Port", port+" on the relay")
	}
	row("Computer", s.Name)
	row("Host key", s.DeviceID)
	if s.LastError != "" {
		row("Last error", warn.Render(strings.Join(strings.Fields(s.LastError), " ")))
	}
	if s.RelayCommand != "" {
		// Not indented and in one piece, so that it can be copied.
		fmt.Fprintf(d.out, "\n%s\n%s\n", faint.Render("From another shell on the relay:"), s.RelayCommand)
	}
}

func (d *display) plainStatus(s Status) {
	fmt.Fprintf(d.out, "%s", s.Phase)
	if s.Destination != "" {
		fmt.Fprintf(d.out, " - %s -> %s", s.Destination, s.RemoteAddress)
	}
	fmt.Fprintln(d.out)
	if s.Name != "" {
		fmt.Fprintln(d.out, "Name:", s.Name)
	}
	if s.DeviceID != "" {
		fmt.Fprintln(d.out, "Device:", s.DeviceID)
	}
	if s.RelayCommand != "" {
		fmt.Fprintln(d.out, "In the assh SSH session: assh 'Get-Location'")
		fmt.Fprintln(d.out, "Other relay sessions:", s.RelayCommand)
	}
	if s.LastError != "" {
		fmt.Fprintln(d.out, "Last error:", s.LastError)
	}
}

// welcome is what the login shell on the relay prints when it is ready, or
// empty for the plain hint. It appears on this terminal, so it is drawn here.
func (d *display) welcome(s Status) string {
	if !d.rich {
		return ""
	}
	var b bytes.Buffer
	w := &display{out: &b, glyphs: d.glyphs}
	if out, ok := d.out.(*colorprofile.Writer); ok {
		w.out = &colorprofile.Writer{Forward: &b, Profile: out.Profile}
	}
	name, example := s.Name, "ls"
	if name == "" {
		name = "Your computer"
	}
	if runtime.GOOS == "windows" {
		example = "Get-Location"
	}
	if d.again {
		w.headline(good, name+" is ready again")
		return b.String()
	}
	fmt.Fprintln(w.out)
	w.headline(good, name+" is ready")
	for _, line := range [][2]string{
		{"assh '" + example + "'", "run a command there"},
		{"assh", "open a shell there"},
		{"assh put, get, sync", "transfer files"},
		{"assh list, assh @NAME ...", "use another computer"},
		{"assh help", "all commands; MCP: assh mcp"},
	} {
		fmt.Fprintln(w.out, usage.Render(line[0])+faint.Render(line[1]))
	}
	fmt.Fprintln(w.out)
	return b.String()
}

// PrintError reports why assh ends.
func PrintError(err error) {
	out, prefix := platform.ConsoleWriter(os.Stderr), "assh:"
	if profile, ok := terminalProfile(os.Stderr); ok {
		out, prefix = &colorprofile.Writer{Forward: out, Profile: profile}, bad.Render(prefix)
	}
	if errors.Is(err, context.Canceled) {
		err = errors.New("interrupted")
	}
	fmt.Fprintln(out, prefix, err)
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
