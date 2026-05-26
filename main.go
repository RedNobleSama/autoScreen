package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image/png"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/kbinani/screenshot"
	"github.com/volcengine/ve-tos-golang-sdk/v2/tos"
	"golang.org/x/sys/windows"
)

const (
	vkF12        = 0x7B
	wmKeyDown    = 0x0100
	wmSysKeyDown = 0x0104
	whKeyboardLL = 13
	swHide       = 0
	mutexName    = "Global\\AwesomeProject5Screenshot"
)

type winPoint struct {
	X, Y int32
}

type winMsg struct {
	Hwnd    windows.Handle
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      winPoint
}

type kbDLLHookStruct struct {
	VkCode      uint32
	ScanCode    uint32
	Flags       uint32
	Time        uint32
	DwExtraInfo uintptr
}

var (
	capturing    atomic.Bool
	onTrigger    func()
	keyboardHook windows.Handle
)

func main() {
	checkErr(loadConfig())
	ensureSingleInstance()
	hideConsole()
	listenF12(captureAndSend)
}

func captureAndSend() {
	defer func() {
		if r := recover(); r != nil {
			// 静默运行，避免 panic 弹出控制台
		}
	}()

	img, err := screenshot.CaptureDisplay(1)
	if err != nil {
		return
	}

	var pngBuf bytes.Buffer
	if err = png.Encode(&pngBuf, img); err != nil {
		return
	}

	imageURL := uploadToTOS(pngBuf.Bytes())
	sendFeishu(imageURL)
}

func uploadToTOS(data []byte) string {

	ctx := context.Background()

	// 初始化 TOS 客户端
	client, err := tos.NewClientV2(
		cfg.TOS.Endpoint,
		tos.WithRegion(cfg.TOS.Region),
		tos.WithCredentials(
			tos.NewStaticCredentials(
				cfg.TOS.AccessKey,
				cfg.TOS.SecretKey,
			),
		),
	)

	checkErr(err)

	// 文件名
	objectKey := fmt.Sprintf(
		"screenshot/%d.png",
		time.Now().UnixNano(),
	)

	// 上传
	_, err = client.PutObjectV2(ctx, &tos.PutObjectV2Input{
		PutObjectBasicInput: tos.PutObjectBasicInput{
			Bucket: cfg.TOS.BucketName,
			Key:    objectKey,
		},
		Content: bytes.NewReader(data),
	})

	checkErr(err)

	// 返回公网 URL
	return fmt.Sprintf(
		"https://%s.tos-%s.volces.com/%s",
		cfg.TOS.BucketName,
		cfg.TOS.Region,
		objectKey,
	)
}

func sendFeishu(imageURL string) {

	timestamp := strconv.FormatInt(time.Now().Unix(), 10)

	sign := genSign(timestamp, cfg.Feishu.Secret)

	body := map[string]interface{}{
		"timestamp": timestamp,
		"sign":      sign,
		"msg_type":  "text",
		"content": map[string]string{
			"text": imageURL,
		},
	}

	data, _ := json.Marshal(body)

	resp, err := http.Post(
		cfg.Feishu.Webhook,
		"application/json",
		bytes.NewBuffer(data),
	)

	checkErr(err)

	defer resp.Body.Close()

	var result map[string]interface{}

	json.NewDecoder(resp.Body).Decode(&result)

	_ = result
}

func genSign(timestamp string, secret string) string {

	stringToSign := timestamp + "\n" + secret

	h := hmac.New(
		sha256.New,
		[]byte(stringToSign),
	)

	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func checkErr(err error) {
	if err != nil {
		panic(err)
	}
}

func ensureSingleInstance() {
	kernel32 := windows.NewLazySystemDLL("kernel32.dll")
	createMutex := kernel32.NewProc("CreateMutexW")
	getLastError := kernel32.NewProc("GetLastError")

	name, _ := windows.UTF16PtrFromString(mutexName)
	_, _, _ = createMutex.Call(0, 0, uintptr(unsafe.Pointer(name)))

	const errorAlreadyExists = 183
	if errno, _, _ := getLastError.Call(); errno == errorAlreadyExists {
		osExit(0)
	}
}

func osExit(code int) {
	kernel32 := windows.NewLazySystemDLL("kernel32.dll")
	exitProcess := kernel32.NewProc("ExitProcess")
	exitProcess.Call(uintptr(code))
}

func hideConsole() {
	kernel32 := windows.NewLazySystemDLL("kernel32.dll")
	getConsoleWindow := kernel32.NewProc("GetConsoleWindow")
	showWindow := windows.NewLazySystemDLL("user32.dll").NewProc("ShowWindow")

	console, _, _ := getConsoleWindow.Call()
	if console != 0 {
		showWindow.Call(console, swHide)
	}
}

func listenF12(trigger func()) {
	onTrigger = trigger

	user32 := windows.NewLazySystemDLL("user32.dll")
	kernel32 := windows.NewLazySystemDLL("kernel32.dll")
	setWindowsHookEx := user32.NewProc("SetWindowsHookExW")
	unhookWindowsHookEx := user32.NewProc("UnhookWindowsHookEx")
	getMessage := user32.NewProc("GetMessageW")
	getModuleHandle := kernel32.NewProc("GetModuleHandleW")

	mod, _, _ := getModuleHandle.Call(0)
	hook, _, err := setWindowsHookEx.Call(
		whKeyboardLL,
		windows.NewCallback(keyboardProc),
		mod,
		0,
	)
	if hook == 0 {
		panic("SetWindowsHookEx failed: " + err.Error())
	}
	keyboardHook = windows.Handle(hook)
	defer unhookWindowsHookEx.Call(hook)

	var m winMsg
	for {
		r, _, _ := getMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
	}
}

func keyboardProc(nCode int, wParam uintptr, lParam uintptr) uintptr {
	user32 := windows.NewLazySystemDLL("user32.dll")
	callNextHookEx := user32.NewProc("CallNextHookEx")

	if nCode >= 0 && (wParam == wmKeyDown || wParam == wmSysKeyDown) {
		kb := (*kbDLLHookStruct)(unsafe.Pointer(lParam))
		if kb.VkCode == vkF12 && capturing.CompareAndSwap(false, true) {
			go func() {
				defer capturing.Store(false)
				onTrigger()
			}()
		}
	}

	ret, _, _ := callNextHookEx.Call(uintptr(keyboardHook), uintptr(nCode), wParam, lParam)
	return ret
}
