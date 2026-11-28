// ip2socks：将 iptables/nftables TPROXY（或 REDIRECT）重定向过来的 TCP 流量，
// 透明地转发到上游 SOCKS5 代理（仅限 Linux 64 位）。
package main

import (
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

// ==================== 配置与入口 ====================

type config struct {
	serverAddr       string
	serverIP         netip.Addr // 由 validate() 解析填充
	serverPort       uint
	listenPort       uint
	authUser         string
	authPass         string
	listen4          string
	listen6          string
	ipv4Only         bool
	ipv6Only         bool
	redirect         bool
	verbose          bool
	logFile          string
	connectTimeout   time.Duration
	halfCloseTimeout time.Duration
}

func parseFlags() *config {
	c := &config{}
	flag.StringVar(&c.serverAddr, "server-addr", "127.0.0.1", "SOCKS5 服务器地址")
	flag.UintVar(&c.serverPort, "server-port", 7072, "SOCKS5 服务器端口")
	flag.StringVar(&c.authUser, "auth-username", "", "SOCKS5 用户名（留空表示无认证）")
	flag.StringVar(&c.authPass, "auth-password", "", "SOCKS5 密码")
	flag.StringVar(&c.listen4, "listen-addr4", "0.0.0.0", "IPv4 监听地址")
	flag.StringVar(&c.listen6, "listen-addr6", "::", "IPv6 监听地址")
	flag.UintVar(&c.listenPort, "listen-port", 7071, "TCP 监听端口")
	flag.DurationVar(&c.connectTimeout, "connect-timeout", 5*time.Second, "建立 SOCKS5 代理连接的总超时（如 500ms、10s）")
	flag.DurationVar(&c.halfCloseTimeout, "half-close-timeout", 120*time.Second, "TCP 单向半关闭后的反向读写兜底超时，0 表示不限制")
	flag.BoolVar(&c.ipv4Only, "ipv4-only", false, "只监听 IPv4")
	flag.BoolVar(&c.ipv6Only, "ipv6-only", false, "只监听 IPv6")
	flag.BoolVar(&c.redirect, "redirect", true, "使用 iptables REDIRECT（SO_ORIGINAL_DST）而不是 TPROXY")
	flag.BoolVar(&c.verbose, "verbose", false, "输出调试日志")
	flag.StringVar(&c.logFile, "log-file", "", "日志文件路径，留空则输出到 stderr")
	flag.Parse()
	return c
}

func (c *config) validate() error {
	switch {
	case flag.NArg() > 0:
		return fmt.Errorf("未知的参数: %v", flag.Args())
	case c.ipv4Only && c.ipv6Only:
		return errors.New("-ipv4-only 和 -ipv6-only 不能同时使用")
	case c.listenPort == 0 || c.listenPort > 65535:
		return errors.New("-listen-port 无效")
	case c.serverPort == 0 || c.serverPort > 65535:
		return errors.New("-server-port 无效")
	case c.connectTimeout <= 0:
		return errors.New("-connect-timeout 必须大于 0")
	case c.halfCloseTimeout < 0:
		return errors.New("-half-close-timeout 不能为负数")
	case c.authUser == "" && c.authPass != "":
		return errors.New("-auth-password 需要配合 -auth-username 使用")
	case len(c.authUser) > 255 || len(c.authPass) > 255:
		return errors.New("-auth-username 和 -auth-password 长度不能超过 255 字节")
	}

	ip, err := netip.ParseAddr(c.serverAddr)
	if err != nil {
		return fmt.Errorf("-server-addr 无效: %w", err)
	}
	c.serverIP = ip.Unmap()

	if !c.ipv6Only {
		if ip4, err := netip.ParseAddr(c.listen4); err != nil || !ip4.Is4() {
			return errors.New("-listen-addr4 必须是有效的 IPv4 地址")
		}
	}
	if !c.ipv4Only {
		if ip6, err := netip.ParseAddr(c.listen6); err != nil || !ip6.Is6() || ip6.Is4In6() {
			return errors.New("-listen-addr6 必须是有效的 IPv6 地址")
		}
	}
	return nil
}

func setupLog(logFile string) (func(), error) {
	if logFile == "" {
		return func() {}, nil
	}
	f, err := os.OpenFile(logFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	log.SetOutput(f)
	return func() { f.Close() }, nil
}

func main() {
	os.Exit(realMain())
}

func realMain() int {
	cfg := parseFlags()
	if err := cfg.validate(); err != nil {
		fmt.Fprintln(os.Stderr, "参数错误:", err)
		return 2
	}
	closeLog, err := setupLog(cfg.logFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "无法打开日志文件:", err)
		return 2
	}
	defer closeLog()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, cfg); err != nil {
		log.Printf("fatal: %v", err)
		return 1
	}
	log.Println("exited cleanly")
	return 0
}

func run(ctx context.Context, cfg *config) error {
	port := strconv.Itoa(int(cfg.listenPort))
	socks := newSOCKS5Client(
		cfg.serverIP,
		cfg.serverPort,
		cfg.authUser,
		cfg.authPass,
		cfg.connectTimeout,
	)

	type family struct{ network, addr string }
	var fams []family
	if !cfg.ipv6Only {
		fams = append(fams, family{"tcp4", net.JoinHostPort(cfg.listen4, port)})
	}
	if !cfg.ipv4Only {
		fams = append(fams, family{"tcp6", net.JoinHostPort(cfg.listen6, port)})
	}

	var listeners []*net.TCPListener
	closeAll := func() {
		for _, ln := range listeners {
			ln.Close()
		}
	}

	tcpSrv := newTCPServer(
		socks,
		cfg.verbose,
		cfg.redirect,
		cfg.halfCloseTimeout,
	)
	tcpSrv.guard = newLoopGuard(uint16(cfg.listenPort))

	var wg sync.WaitGroup
	for _, f := range fams {
		ln, err := listenTCP(ctx, f.network, f.addr, !cfg.redirect)
		if err != nil {
			closeAll()
			return fmt.Errorf("listen %s %s: %w", f.network, f.addr, err)
		}
		listeners = append(listeners, ln)
		log.Printf("listening %s (%s)", ln.Addr(), f.network)
		wg.Add(1)
		go func(l *net.TCPListener) {
			defer wg.Done()
			tcpSrv.serve(ctx, l)
		}(ln)
	}

	log.Printf("started, socks5=%s redirect=%v", socks.server, cfg.redirect)
	<-ctx.Done()
	log.Println("shutting down...")
	closeAll()

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		log.Println("shutdown timed out, forcing exit")
	}
	return nil
}

// ==================== Linux 透明代理底层 Socket 控制 ====================

const (
	tcpUserTimeout  = 18 // TCP_USER_TIMEOUT
	ipTransparent   = 19 // IP_TRANSPARENT
	ipv6Transparent = 75 // IPV6_TRANSPARENT
	soOriginalDst   = 80 // SO_ORIGINAL_DST / IP6T_SO_ORIGINAL_DST

	// KeepAlive 设 30s 同时配置 TCP_KEEPIDLE=30s、TCP_KEEPINTVL=30s；
	// 配合 TCP_USER_TIMEOUT=210s（30 + 6*30），统一在 210s 内收敛空闲断网、重传超时及零窗口僵死。
	tcpKeepAliveInterval = 30 * time.Second
	tcpKeepAliveIdle     = 30 * time.Second
	tcpKeepAliveCnt      = 6
	tcpUserTimeoutMs     = int((tcpKeepAliveIdle + tcpKeepAliveCnt*tcpKeepAliveInterval) / time.Millisecond)
)

var tcpKeepAlive = net.KeepAliveConfig{
	Enable:   true,
	Idle:     tcpKeepAliveIdle,
	Interval: tcpKeepAliveInterval,
	Count:    tcpKeepAliveCnt,
}

func rawGetsockopt(fd, level, opt uintptr, buf *byte, size *uint32) syscall.Errno {
	_, _, e := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, level, opt,
		uintptr(unsafe.Pointer(buf)), uintptr(unsafe.Pointer(size)), 0)
	return e
}

func sockControl(transparent bool) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			f := int(fd)
			if serr = syscall.SetsockoptInt(f, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); serr != nil {
				serr = fmt.Errorf("SO_REUSEADDR: %w", serr)
				return
			}
			// 设置在监听 socket 上，accept 出的每条连接自动继承，零建连 syscall 开销。
			if serr = syscall.SetsockoptInt(f, syscall.IPPROTO_TCP, tcpUserTimeout, tcpUserTimeoutMs); serr != nil {
				serr = fmt.Errorf("TCP_USER_TIMEOUT: %w", serr)
				return
			}
			if transparent {
				level, opt := syscall.SOL_IP, ipTransparent
				if strings.HasSuffix(network, "6") {
					level, opt = syscall.SOL_IPV6, ipv6Transparent
				}
				if serr = syscall.SetsockoptInt(f, level, opt, 1); serr != nil {
					serr = fmt.Errorf("IP(V6)_TRANSPARENT (需要 CAP_NET_ADMIN): %w", serr)
				}
			}
		})
		if err != nil {
			return err
		}
		return serr
	}
}

func dialControl(network, address string, c syscall.RawConn) error {
	var serr error
	err := c.Control(func(fd uintptr) {
		if serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpUserTimeout, tcpUserTimeoutMs); serr != nil {
			serr = fmt.Errorf("TCP_USER_TIMEOUT: %w", serr)
		}
	})
	if err != nil {
		return err
	}
	return serr
}

func listenTCP(ctx context.Context, network, addr string, transparent bool) (*net.TCPListener, error) {
	lc := net.ListenConfig{
		Control:         sockControl(transparent),
		KeepAliveConfig: tcpKeepAlive,
	}
	lc.SetMultipathTCP(false)
	ln, err := lc.Listen(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return ln.(*net.TCPListener), nil
}

func tcpOrigDst(c *net.TCPConn, redirect bool) (netip.AddrPort, error) {
	local := c.LocalAddr().(*net.TCPAddr).AddrPort()
	local = netip.AddrPortFrom(local.Addr().Unmap(), local.Port())
	if !redirect {
		return local, nil
	}

	rc, err := c.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, err
	}
	var (
		res  netip.AddrPort
		serr error
	)
	err = rc.Control(func(fd uintptr) {
		var buf [28]byte // 足够容纳 sockaddr_in6
		size := uint32(len(buf))
		level := uintptr(syscall.SOL_IP)
		if !local.Addr().Is4() {
			level = uintptr(syscall.SOL_IPV6)
		}
		if e := rawGetsockopt(fd, level, soOriginalDst, &buf[0], &size); e != 0 {
			serr = fmt.Errorf("SO_ORIGINAL_DST: %w", e)
			return
		}
		port := binary.BigEndian.Uint16(buf[2:4])
		if level == uintptr(syscall.SOL_IP) {
			res = netip.AddrPortFrom(netip.AddrFrom4([4]byte(buf[4:8])), port)
		} else {
			res = netip.AddrPortFrom(netip.AddrFrom16([16]byte(buf[8:24])).Unmap(), port)
		}
	})
	if err != nil {
		return netip.AddrPort{}, err
	}
	return res, serr
}

// ==================== SOCKS5 客户端 ====================

const (
	socksVer5       = 0x05
	socksCmdConnect = 0x01

	socksAtypIPv4   = 0x01
	socksAtypDomain = 0x03
	socksAtypIPv6   = 0x04

	socksAuthNone = 0x00
	socksAuthPass = 0x02
	socksAuthNoOK = 0xff
)

var socksReplyText = map[byte]string{
	0x01: "general SOCKS server failure",
	0x02: "connection not allowed by ruleset",
	0x03: "network unreachable",
	0x04: "host unreachable",
	0x05: "connection refused",
	0x06: "TTL expired",
	0x07: "command not supported",
	0x08: "address type not supported",
}

type socks5Client struct {
	dialNet        string
	server         string
	user           string
	pass           string
	connectTimeout time.Duration
	dialer         net.Dialer
}

func newSOCKS5Client(serverIP netip.Addr, serverPort uint, user, pass string, connectTimeout time.Duration) *socks5Client {
	dialNet := "tcp6"
	if serverIP.Is4() {
		dialNet = "tcp4"
	}
	d := net.Dialer{
		Timeout:         connectTimeout,
		KeepAliveConfig: tcpKeepAlive,
		Control:         dialControl,
	}
	return &socks5Client{
		dialNet:        dialNet,
		server:         netip.AddrPortFrom(serverIP, uint16(serverPort)).String(),
		user:           user,
		pass:           pass,
		connectTimeout: connectTimeout,
		dialer:         d,
	}
}

func (c *socks5Client) negotiate(conn net.Conn) error {
	var greet [4]byte
	greet[0] = socksVer5
	greetLen := 3
	greet[1] = 1
	greet[2] = socksAuthNone
	if c.user != "" {
		greet[1] = 2
		greet[3] = socksAuthPass
		greetLen = 4
	}
	if _, err := conn.Write(greet[:greetLen]); err != nil {
		return fmt.Errorf("socks5 greeting: %w", err)
	}

	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fmt.Errorf("socks5 greeting reply: %w", err)
	}
	if resp[0] != socksVer5 {
		return fmt.Errorf("socks5: bad version %d in greeting reply", resp[0])
	}

	switch resp[1] {
	case socksAuthNone:
		return nil
	case socksAuthPass:
		if c.user == "" {
			return errors.New("socks5: server demands authentication but no credentials configured")
		}
		if len(c.user) > 255 || len(c.pass) > 255 {
			return errors.New("socks5: username/password too long")
		}
		msg := make([]byte, 0, 3+len(c.user)+len(c.pass))
		msg = append(msg, 0x01, byte(len(c.user)))
		msg = append(msg, c.user...)
		msg = append(msg, byte(len(c.pass)))
		msg = append(msg, c.pass...)
		if _, err := conn.Write(msg); err != nil {
			return fmt.Errorf("socks5 auth: %w", err)
		}
		var ar [2]byte
		if _, err := io.ReadFull(conn, ar[:]); err != nil {
			return fmt.Errorf("socks5 auth reply: %w", err)
		}
		if ar[0] != 0x01 {
			return fmt.Errorf("socks5: invalid auth version 0x%02x", ar[0])
		}
		if ar[1] != 0x00 {
			return errors.New("socks5: authentication failed")
		}
		return nil
	case socksAuthNoOK:
		return errors.New("socks5: no acceptable authentication method")
	default:
		return fmt.Errorf("socks5: unsupported auth method 0x%02x", resp[1])
	}
}

func (c *socks5Client) request(conn net.Conn, dst netip.AddrPort) error {
	var buf [22]byte
	buf[0], buf[1], buf[2] = socksVer5, socksCmdConnect, 0x00
	var reqLen int
	if a := dst.Addr(); a.Is4() {
		a4 := a.As4()
		buf[3] = socksAtypIPv4
		copy(buf[4:8], a4[:])
		binary.BigEndian.PutUint16(buf[8:10], dst.Port())
		reqLen = 10
	} else {
		a16 := a.As16()
		buf[3] = socksAtypIPv6
		copy(buf[4:20], a16[:])
		binary.BigEndian.PutUint16(buf[20:22], dst.Port())
		reqLen = 22
	}
	if _, err := conn.Write(buf[:reqLen]); err != nil {
		return fmt.Errorf("socks5 request: %w", err)
	}

	// 先读 5 字节：VER REP RSV ATYP + 地址首字节（IPv4 第 1 字节 / 域名长度 / IPv6 第 1 字节）
	if _, err := io.ReadFull(conn, buf[:5]); err != nil {
		return fmt.Errorf("socks5 reply: %w", err)
	}
	if buf[0] != socksVer5 {
		return fmt.Errorf("socks5: bad version %d in reply", buf[0])
	}
	if buf[1] != 0x00 {
		txt, ok := socksReplyText[buf[1]]
		if !ok {
			txt = "unknown error"
		}
		return fmt.Errorf("socks5: %s (0x%02x)", txt, buf[1])
	}

	switch buf[3] {
	case socksAtypIPv4: // 还剩 3 字节地址 + 2 字节端口
		_, err := io.ReadFull(conn, buf[5:10])
		return err
	case socksAtypIPv6: // 还剩 15 字节地址 + 2 字节端口
		_, err := io.ReadFull(conn, buf[5:22])
		return err
	case socksAtypDomain: // 还剩 L 字节域名 + 2 字节端口
		domain := make([]byte, int(buf[4])+2)
		if _, err := io.ReadFull(conn, domain); err != nil {
			return fmt.Errorf("socks5 reply domain: %w", err)
		}
		return nil
	default:
		return fmt.Errorf("socks5: unknown address type 0x%02x in reply", buf[3])
	}
}

func (c *socks5Client) Connect(dst netip.AddrPort) (*net.TCPConn, error) {
	deadline := time.Now().Add(c.connectTimeout)

	raw, err := c.dialer.Dial(c.dialNet, c.server)
	if err != nil {
		return nil, fmt.Errorf("dial socks5 server: %w", err)
	}
	conn := raw.(*net.TCPConn)

	_ = conn.SetDeadline(deadline)
	if err := c.negotiate(conn); err != nil {
		conn.Close()
		return nil, err
	}
	if err := c.request(conn, dst); err != nil {
		conn.Close()
		return nil, err
	}

	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// ==================== 自环防护 ====================

// loopGuard 识别「目的地址就是代理自己的监听端口」的流量。
type loopGuard struct {
	port  uint16
	addrs []netip.Addr
}

func newLoopGuard(port uint16) *loopGuard {
	g := &loopGuard{port: port}
	ifaddrs, _ := net.InterfaceAddrs() // 失败时只剩回环/未指定地址的判断
	for _, a := range ifaddrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		addr, ok := netip.AddrFromSlice(ipn.IP)
		if !ok {
			continue
		}
		g.addrs = append(g.addrs, addr.Unmap().WithZone(""))
	}
	return g
}

// isSelf 判断 dst 是否指向本机的监听端口。g 为 nil 时恒为 false。
func (g *loopGuard) isSelf(dst netip.AddrPort) bool {
	if g == nil || dst.Port() != g.port {
		return false
	}
	a := dst.Addr().Unmap().WithZone("")
	if a.IsLoopback() || a.IsUnspecified() {
		return true
	}
	for _, ip := range g.addrs {
		if ip == a {
			return true
		}
	}
	return false
}

// ==================== TCP 透明代理服务 ====================

type tcpServer struct {
	socks            *socks5Client
	debug            bool
	redirect         bool
	halfCloseTimeout time.Duration
	guard            *loopGuard // 可为 nil
}

func newTCPServer(socks *socks5Client, debug, redirect bool, halfCloseTimeout time.Duration) *tcpServer {
	return &tcpServer{
		socks:            socks,
		debug:            debug,
		redirect:         redirect,
		halfCloseTimeout: halfCloseTimeout,
	}
}

func (s *tcpServer) serve(ctx context.Context, ln *net.TCPListener) {
	var delay time.Duration
	for {
		c, err := ln.AcceptTCP()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			if delay == 0 {
				delay = 5 * time.Millisecond
			} else if delay *= 2; delay > time.Second {
				delay = time.Second
			}
			log.Printf("tcp accept failed, retrying in %v: %v", delay, err)
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return
			}
			continue
		}
		delay = 0

		go s.handle(c)
	}
}

func (s *tcpServer) handle(client *net.TCPConn) {
	defer client.Close()

	dst, err := tcpOrigDst(client, s.redirect)
	if err != nil {
		log.Printf("cannot get original destination (%s): %v", client.RemoteAddr(), err)
		return
	}
	if s.guard.isSelf(dst) {
		log.Printf("rejecting direct connection to listen port: %s -> %s", client.RemoteAddr(), dst)
		return
	}
	if s.debug {
		log.Printf("tcp new: %s -> %s", client.RemoteAddr(), dst)
	}

	upstream, err := s.socks.Connect(dst)
	if err != nil {
		log.Printf("socks5 connect %s -> %s failed: %v", client.RemoteAddr(), dst, err)
		return
	}
	defer upstream.Close()

	relay(client, upstream, s.halfCloseTimeout)
	if s.debug {
		log.Printf("tcp closed: %s -> %s", client.RemoteAddr(), dst)
	}
}

func relay(a, b *net.TCPConn, halfCloseTimeout time.Duration) {
	var (
		wg   sync.WaitGroup
		half atomic.Bool // 任一方向已正常 EOF
	)
	// pipe 把 src 的数据拷到 dst（保持裸 *net.TCPConn 以走 Linux splice 零拷贝）。
	pipe := func(dst, src *net.TCPConn) {
		for {
			n, err := io.Copy(dst, src)
			if err == nil {
				break
			}
			// 半关闭后的读超时：只要这一轮有数据流动就视为活跃，续期后继续；
			// 整整一个窗口没有任何数据才算空闲，按兜底超时关闭。
			if ne, ok := err.(net.Error); ok && ne.Timeout() && half.Load() && n > 0 {
				_ = src.SetReadDeadline(time.Now().Add(halfCloseTimeout))
				continue
			}
			dst.Close()
			src.Close()
			return
		}
		_ = dst.CloseWrite()
		if halfCloseTimeout > 0 {
			half.Store(true)
			_ = dst.SetReadDeadline(time.Now().Add(halfCloseTimeout)) // 对向 pipe 正在读 dst
		}
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		pipe(a, b)
	}()
	pipe(b, a)
	wg.Wait()
}
