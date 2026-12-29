/*
 * puttytab.cpp - a tabbed host for independent PuTTY processes.
 *
 * Keeping each terminal in its own process leaves configuration dialogs,
 * authentication prompts, and protocol handling entirely in PuTTY.
 */

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <windowsx.h>
#include <commctrl.h>
#include <shellapi.h>

#include <algorithm>
#include <array>
#include <cwctype>
#include <deque>
#include <iterator>
#include <memory>
#include <span>
#include <string>
#include <utility>
#include <vector>

extern "C"
{
#include "cert_portable.h"
}
#include "puttytab-rc.h"
#include "theme.h"
#include "winutils.h"
#include "urls.h"
#include "search.h"

constexpr wchar_t WindowClassName[] = L"PuTTYTab";
constexpr wchar_t WindowTitle[] = L"PuTTYTab";
constexpr wchar_t SessionRegistryPath[] = L"Software\\SimonTatham\\PuTTY\\Sessions";
constexpr wchar_t SettingsRegistryPath[] = L"Software\\SimonTatham\\PuTTY\\PuTTYTab";
constexpr wchar_t AlwaysOnTopSetting[] = L"AlwaysOnTop";
constexpr wchar_t StatusBarVisibleSetting[] = L"StatusBarVisible";
constexpr wchar_t ConnectBarVisibleSetting[] = L"ConnectBarVisible";
constexpr wchar_t ClickableUrlsSetting[] = L"ClickableUrls";

constexpr UINT_PTR PollTimer = 1;
constexpr UINT PollInterval = 200;
constexpr ULONGLONG ScrollbarHideDelay = 1000;
constexpr ULONGLONG CloseRequestTimeout = 1500;
constexpr UINT WmShortcut = WM_APP + 1;
constexpr UINT WmActivateTab = WM_APP + 2;
constexpr UINT WmMenuMnemonic = WM_APP + 3;
constexpr UINT WmFocusConnectBar = WM_APP + 4;
constexpr UINT WmUpdateUrlCursor = WM_APP + 6;
constexpr UINT_PTR TabHostSubclass = 101;
constexpr UINT_PTR ConnectBarSubclass = 102;

// Private WM_SYSCOMMAND values used by the sibling PuTTY executable.
constexpr WPARAM PuttyShowLog = 0x0010;
constexpr WPARAM PuttyDuplicateSession = 0x0030;
constexpr WPARAM PuttyRestart = 0x0040;
constexpr WPARAM PuttyReconfigure = 0x0050;
constexpr WPARAM PuttyClearScrollback = 0x0060;
constexpr WPARAM PuttyReset = 0x0070;
constexpr WPARAM PuttyHelp = 0x0140;
constexpr WPARAM PuttyAbout = 0x0150;
constexpr WPARAM PuttyCopyAll = 0x0170;
constexpr WPARAM PuttyCopy = 0x0190;
constexpr WPARAM PuttyPaste = 0x01A0;
constexpr WPARAM PuttyFocus = 0x01B0;
constexpr WPARAM PuttyScroll = 0x01C0;

struct ProcessWindows
{
    DWORD processId = 0;
    HWND terminal = nullptr;
    HWND dialog = nullptr;
    HWND visible = nullptr;
};

enum class KeyState : BYTE
{
    Idle,
    Passed,
    Consumed
};

struct TabGroup
{
    std::wstring name;
    COLORREF color = CLR_INVALID;
};

struct TabColor
{
    const wchar_t *name;
    COLORREF color;
};

struct UrlClick
{
    DWORD processId, time;
    std::wstring url;
};

constexpr TabColor TabColors[] = {
    {L"&Red", RGB(220, 75, 75)}, {L"&Orange", RGB(230, 135, 50)}, {L"&Yellow", RGB(205, 175, 35)},
    {L"&Green", RGB(75, 175, 95)}, {L"&Teal", RGB(40, 175, 175)}, {L"&Blue", RGB(70, 145, 230)},
    {L"&Purple", RGB(160, 110, 220)}, {L"Pin&k", RGB(220, 110, 170)}};

struct Session
{
    DWORD processId = 0;
    UniqueHandle process;
    HWND terminal = nullptr;
    HWND originalParent = nullptr;
    LONG_PTR originalStyle = 0;
    LONG_PTR originalExtendedStyle = 0;
    RECT originalRect{};
    std::wstring title = L"Starting PuTTY...";
    std::wstring detectedTitle = title;
    std::wstring customTitle;
    std::shared_ptr<TabGroup> group;
    COLORREF color = CLR_INVALID;
    ULONGLONG closeRequestedAt = 0;
    ULONGLONG scrollbarMissingSince = 0;
    bool attached = false;
    bool frameRefreshPending = false;
    bool attachFailed = false;
    bool hasScrollbar = false;
    bool closing = false;
    bool closeBlocked = false;
    bool locked = false;
};

static bool IsPuttyTerminal(HWND window)
{
    wchar_t className[64]{};
    if (!GetClassNameW(window, className, static_cast<int>(std::size(className)))) return false;
    return wcscmp(className, L"PuTTY") == 0 || wcscmp(className, L"PuTTY.ansi") == 0;
}

static bool IsSessionTerminal(const Session &session)
{
    if (!session.terminal || !IsWindow(session.terminal) || !IsPuttyTerminal(session.terminal)) return false;
    DWORD processId = 0;
    GetWindowThreadProcessId(session.terminal, &processId);
    return processId == session.processId;
}

static bool HasVisibleScrollbar(HWND window)
{
    if (GetWindowLongPtrW(window, GWL_STYLE) & WS_VSCROLL) return true;
    SCROLLBARINFO scrollbar{sizeof(scrollbar)};
    return GetScrollBarInfo(window, OBJID_VSCROLL, &scrollbar) &&
        !(scrollbar.rgstate[0] & (STATE_SYSTEM_INVISIBLE | STATE_SYSTEM_OFFSCREEN));
}

static bool IsDisconnectedTerminal(const Session &session)
{
    return IsSessionTerminal(session) && GetPropW(session.terminal, L"PuTTY.SessionInactive");
}

static bool ReadBooleanSetting(const wchar_t *name, bool fallback)
{
    DWORD value = 0;
    DWORD size = sizeof(value);
    LSTATUS status =
        RegGetValueW(HKEY_CURRENT_USER, SettingsRegistryPath, name, RRF_RT_REG_DWORD, nullptr, &value, &size);
    return status == ERROR_SUCCESS && size == sizeof(value) ? value != 0 : fallback;
}

static void WriteBooleanSetting(const wchar_t *name, bool enabled)
{
    DWORD value = enabled ? 1 : 0;
    RegSetKeyValueW(HKEY_CURRENT_USER, SettingsRegistryPath, name, REG_DWORD, &value, sizeof(value));
}

static bool SetWindowLongPtrValue(HWND window, int index, LONG_PTR value)
{
    SetLastError(ERROR_SUCCESS);
    LONG_PTR previous = SetWindowLongPtrW(window, index, value);
    return previous || GetLastError() == ERROR_SUCCESS;
}

static BOOL CALLBACK FindProcessWindows(HWND window, LPARAM parameter)
{
    // Capture PuTTY's terminal, dialog, and first visible window for each tracked process.
    auto windows = *reinterpret_cast<std::span<ProcessWindows> *>(parameter);
    DWORD processId = 0;
    GetWindowThreadProcessId(window, &processId);
    auto found = std::ranges::find(windows, processId, &ProcessWindows::processId);
    if (found == windows.end()) return TRUE;
    auto &result = *found;
    if (IsPuttyTerminal(window)) result.terminal = window;
    if (IsWindowVisible(window))
    {
        if (!result.visible) result.visible = window;

        // Custom PuTTY prompts can leave their owner enabled. Ignore modeless tools such as Event Log.
        wchar_t className[64]{};
        if (result.dialog || !IsWindowEnabled(window) ||
            !GetClassNameW(window, className, static_cast<int>(std::size(className)))) return TRUE;
        HWND owner = GetWindow(window, GW_OWNER);
        if (!wcscmp(className, L"PuTTYConfigBox") || !wcscmp(className, L"PuTTYHostKeyDialog") ||
            !wcscmp(className, L"PuTTYHostKeyMoreInfo") ||
            (!wcscmp(className, L"#32770") && (!owner || !IsWindowEnabled(owner))))
            result.dialog = window;
    }
    return TRUE;
}

static ProcessWindows WindowsForProcess(DWORD processId)
{
    ProcessWindows result{processId};
    std::span windows(&result, 1);
    EnumWindows(FindProcessWindows, reinterpret_cast<LPARAM>(&windows));
    return result;
}

static bool CanUseTerminal(const Session *session)
{
    // A PuTTY prompt can run its own message loop while the terminal is still enabled.
    return session && !session->closing && IsSessionTerminal(*session) && IsWindowEnabled(session->terminal) &&
        !IsHungAppWindow(session->terminal) && !WindowsForProcess(session->processId).dialog;
}

static std::wstring QuoteArgument(const std::wstring &argument)
{
    if (!argument.empty() && argument.find_first_of(L" \t\n\v\"") == std::wstring::npos) return argument;

    // Apply Windows command-line quoting rules for embedded backslashes and quotation marks.
    std::wstring result = L"\"";
    size_t backslashes = 0;
    for (wchar_t character : argument)
    {
        if (character == L'\\')
        {
            ++backslashes;
            continue;
        }

        if (character == L'\"')
        {
            result.append(backslashes * 2 + 1, L'\\');
            result.push_back(character);
        }
        else
        {
            result.append(backslashes, L'\\');
            result.push_back(character);
        }
        backslashes = 0;
    }

    result.append(backslashes * 2, L'\\');
    result.push_back(L'\"');
    return result;
}

static bool InsertTopMenu(HMENU parent, UINT position, HMENU submenu, const wchar_t *label)
{
    MENUITEMINFOW item{sizeof(item)};
    item.fMask = MIIM_DATA | MIIM_FTYPE | MIIM_STRING | MIIM_SUBMENU;
    item.fType = MFT_OWNERDRAW;
    item.hSubMenu = submenu;
    item.dwItemData = reinterpret_cast<ULONG_PTR>(label);
    item.dwTypeData = const_cast<wchar_t *>(label);
    item.cch = static_cast<UINT>(wcslen(label));
    return InsertMenuItemW(parent, position, TRUE, &item) != FALSE;
}

static std::wstring EscapeLabel(std::wstring label)
{
    for (size_t offset = 0; (offset = label.find(L'&', offset)) != std::wstring::npos; offset += 2)
        label.insert(offset, 1, L'&');
    return label;
}

static int HexValue(wchar_t character)
{
    if (character >= L'0' && character <= L'9') return character - L'0';
    if (character >= L'a' && character <= L'f') return character - L'a' + 10;
    if (character >= L'A' && character <= L'F') return character - L'A' + 10;
    return -1;
}

static std::wstring DecodeSessionName(const std::wstring &encoded)
{
    // Decode PuTTY's percent-escaped registry key into its display name.
    std::string bytes;
    bytes.reserve(encoded.size());
    for (size_t index = 0; index < encoded.size(); ++index)
    {
        if (encoded[index] == L'%' && index + 2 < encoded.size())
        {
            int high = HexValue(encoded[index + 1]);
            int low = HexValue(encoded[index + 2]);
            if (high >= 0 && low >= 0)
            {
                bytes.push_back(static_cast<char>((high << 4) | low));
                index += 2;
                continue;
            }
        }

        if (encoded[index] > 0xFF) return encoded;
        bytes.push_back(static_cast<char>(encoded[index]));
    }
    int length = MultiByteToWideChar(CP_ACP, 0, bytes.data(), static_cast<int>(bytes.size()), nullptr, 0);
    std::wstring result(static_cast<size_t>(length), L'\0');
    if (length) MultiByteToWideChar(CP_ACP, 0, bytes.data(), static_cast<int>(bytes.size()), result.data(), length);
    return result;
}

static std::wstring ErrorText(const wchar_t *operation, DWORD error = GetLastError())
{
    // Format a Win32 error and trim trailing line endings for inline display.
    wchar_t *message = nullptr;
    FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr,
        error, 0, reinterpret_cast<wchar_t *>(&message), 0, nullptr);
    std::wstring result = operation;
    result += L" failed";
    if (message)
    {
        result += L": ";
        result += message;
        while (!result.empty() && (result.back() == L'\r' || result.back() == L'\n')) result.pop_back();
        LocalFree(message);
    }
    return result;
}

struct TextDialogState
{
    std::wstring *value = nullptr;
    UniqueGdiObject font;
    std::vector<HWND> controls;
};

static void LayoutTextDialog(HWND dialog, TextDialogState &state, const RECT *suggested = nullptr)
{
    UINT dpi = GetDpiForWindow(dialog);
    UniqueGdiObject font = CreateMessageFont(dialog);
    if (!font) return;
    SendMessageW(dialog, WM_SETFONT, reinterpret_cast<WPARAM>(font.get()), FALSE);
    for (HWND control : state.controls) SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(font.get()), FALSE);
    state.font = std::move(font);

    RECT position{};
    if (suggested) position = *suggested;
    else GetWindowRect(dialog, &position);
    MONITORINFO monitor{sizeof(monitor)};
    if (!GetMonitorInfoW(MonitorFromRect(&position, MONITOR_DEFAULTTONEAREST), &monitor)) return;
    RECT border{};
    AdjustWindowRectExForDpi(&border, static_cast<DWORD>(GetWindowLongPtrW(dialog, GWL_STYLE)), FALSE,
        static_cast<DWORD>(GetWindowLongPtrW(dialog, GWL_EXSTYLE)), dpi);
    int margin = MulDiv(12, dpi, USER_DEFAULT_SCREEN_DPI);
    int gap = MulDiv(8, dpi, USER_DEFAULT_SCREEN_DPI);
    int textHeight = MeasureControlText(GetDlgItem(dialog, IDC_TEXT_VALUE), L"Mg").cy;
    int buttonWidth = MulDiv(80, dpi, USER_DEFAULT_SCREEN_DPI);
    int width = MulDiv(440, dpi, USER_DEFAULT_SCREEN_DPI);
    for (HWND control : state.controls)
    {
        int id = GetDlgCtrlID(control);
        int textWidth = MeasureControlText(control, WindowText(control), 0).cx;
        if (id == IDOK || id == IDCANCEL) buttonWidth = std::max(buttonWidth, textWidth + margin * 2);
        else if (id != IDC_TEXT_VALUE) width = std::max(width, textWidth + margin * 2);
    }
    int available = monitor.rcWork.right - monitor.rcWork.left - (border.right - border.left) - margin * 2;
    width = std::min(width, available);
    width = std::max(width, buttonWidth * 2 + gap + margin * 2);
    int y = margin;
    for (HWND control : state.controls)
    {
        int id = GetDlgCtrlID(control);
        if (id == IDOK || id == IDCANCEL) continue;
        int height = id == IDC_TEXT_VALUE ? textHeight + gap :
            static_cast<int>(MeasureControlText(control, WindowText(control), 0, width - margin * 2).cy);
        SetWindowPos(control, nullptr, margin, y, width - margin * 2, height, SWP_NOACTIVATE | SWP_NOZORDER);
        y += height + gap;
    }
    int buttonHeight = textHeight + margin;
    SetWindowPos(GetDlgItem(dialog, IDOK), nullptr, width - margin - buttonWidth * 2 - gap, y,
        buttonWidth, buttonHeight, SWP_NOACTIVATE | SWP_NOZORDER);
    SetWindowPos(GetDlgItem(dialog, IDCANCEL), nullptr, width - margin - buttonWidth, y,
        buttonWidth, buttonHeight, SWP_NOACTIVATE | SWP_NOZORDER);
    int height = y + buttonHeight + margin + border.bottom - border.top;
    width += border.right - border.left;
    int left = (position.left + position.right - width) / 2;
    int top = (position.top + position.bottom - height) / 2;
    left = std::clamp(left, static_cast<int>(monitor.rcWork.left),
        std::max(static_cast<int>(monitor.rcWork.left), static_cast<int>(monitor.rcWork.right) - width));
    top = std::clamp(top, static_cast<int>(monitor.rcWork.top),
        std::max(static_cast<int>(monitor.rcWork.top), static_cast<int>(monitor.rcWork.bottom) - height));
    SetWindowPos(dialog, nullptr, left, top, width, height, SWP_NOACTIVATE | SWP_NOZORDER);
    RedrawWindow(dialog, nullptr, nullptr, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN);
}

static INT_PTR CALLBACK TextDialogProc(HWND dialog, UINT message, WPARAM wParam, LPARAM lParam)
{
    auto *state = reinterpret_cast<TextDialogState *>(GetWindowLongPtrW(dialog, GWLP_USERDATA));
    if (message == WM_NCDESTROY)
    {
        std::unique_ptr<TextDialogState> cleanup(state);
        SetWindowLongPtrW(dialog, GWLP_USERDATA, 0);
        return FALSE;
    }
    // Reapply themed dialog controls when Windows changes colour preferences.
    if (message == WM_SETTINGCHANGE || theme::IsSystemThemeChange(message, lParam) || message == WM_DPICHANGED)
    {
        if (state)
            LayoutTextDialog(dialog, *state, message == WM_DPICHANGED ? reinterpret_cast<RECT *>(lParam) : nullptr);
        theme::Refresh();
        theme::ApplyWindowTree(dialog);
        return TRUE;
    }

    // Theme and center the modal text-entry dialog over its owner.
    if (message == WM_INITDIALOG)
    {
        auto data = std::make_unique<TextDialogState>();
        data->value = reinterpret_cast<std::wstring *>(lParam);
        for (HWND control = GetWindow(dialog, GW_CHILD); control; control = GetWindow(control, GW_HWNDNEXT))
            data->controls.push_back(control);
        state = data.release();
        SetWindowLongPtrW(dialog, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(state));
        SetDialogDpiChangeBehavior(dialog, DDC_DISABLE_ALL, DDC_DISABLE_ALL);
        SetWindowTextW(GetDlgItem(dialog, IDC_TEXT_VALUE), state->value->c_str());
        SendDlgItemMessageW(dialog, IDC_TEXT_VALUE, EM_SETSEL, 0, -1);
        LayoutTextDialog(dialog, *state);
        theme::ApplyWindowTree(dialog);
        HWND owner = GetWindow(dialog, GW_OWNER);
        RECT dialogRect{}, ownerRect{};
        if (owner && GetWindowRect(dialog, &dialogRect) && GetWindowRect(owner, &ownerRect))
        {
            int width = dialogRect.right - dialogRect.left;
            int height = dialogRect.bottom - dialogRect.top;
            int x = ownerRect.left + (ownerRect.right - ownerRect.left - width) / 2;
            int y = ownerRect.top + (ownerRect.bottom - ownerRect.top - height) / 2;
            MONITORINFO monitor{sizeof(monitor)};
            if (GetMonitorInfoW(MonitorFromWindow(owner, MONITOR_DEFAULTTONEAREST), &monitor))
            {
                int workLeft = monitor.rcWork.left;
                int workTop = monitor.rcWork.top;
                int workRight = monitor.rcWork.right;
                int workBottom = monitor.rcWork.bottom;
                x = std::clamp(x, workLeft, std::max(workLeft, workRight - width));
                y = std::clamp(y, workTop, std::max(workTop, workBottom - height));
            }
            SetWindowPos(dialog, nullptr, x, y, 0, 0, SWP_NOACTIVATE | SWP_NOSIZE | SWP_NOZORDER);
        }
        SetFocus(GetDlgItem(dialog, IDC_TEXT_VALUE));
        return FALSE;
    }
    if (message == WM_CTLCOLORDLG || message == WM_CTLCOLORSTATIC || message == WM_CTLCOLORBTN ||
        message == WM_CTLCOLOREDIT || message == WM_CTLCOLORLISTBOX)
        return reinterpret_cast<INT_PTR>(
            theme::HandleCtlColor(message, reinterpret_cast<HDC>(wParam), reinterpret_cast<HWND>(lParam)));

    // Return the entered text only when the user accepts the dialog.
    UINT command = LOWORD(wParam);
    if (message != WM_COMMAND || (command != IDOK && command != IDCANCEL)) return FALSE;
    if (command == IDOK && state) *state->value = WindowText(GetDlgItem(dialog, IDC_TEXT_VALUE));
    EndDialog(dialog, command);
    return TRUE;
}

class App
{
  public:

    explicit App(HINSTANCE instance) : instance_(instance)
    {
        current_ = this;
    }

    ~App()
    {
        if (keyboardHook_) UnhookWindowsHookEx(keyboardHook_);
        if (mouseHook_) UnhookWindowsHookEx(mouseHook_);
        search_.Shutdown();
        theme::Shutdown();
        current_ = nullptr;
    }

    bool Initialise(int showCommand)
    {
        INITCOMMONCONTROLSEX controls{sizeof(controls), ICC_TAB_CLASSES | ICC_BAR_CLASSES};
        InitCommonControlsEx(&controls);
        theme::Initialise();
        alwaysOnTop_ = ReadBooleanSetting(AlwaysOnTopSetting, false);
        statusVisible_ = ReadBooleanSetting(StatusBarVisibleSetting, true);
        connectBarVisible_ = ReadBooleanSetting(ConnectBarVisibleSetting, true);

        // Resolve the sibling PuTTY executable and initialise host integration state.
        std::wstring executable(32768, L'\0');
        DWORD length = GetModuleFileNameW(nullptr, executable.data(), static_cast<DWORD>(executable.size()));
        if (!length || length == executable.size())
        {
            MessageBoxW(nullptr, L"Unable to locate puttytab.exe.", WindowTitle, MB_OK | MB_ICONERROR);
            return false;
        }
        executable.resize(length);
        size_t separator = executable.find_last_of(L"\\/");
        puttyPath_ = executable.substr(0, separator + 1) + L"putty.exe";

        using SetAppId = HRESULT(WINAPI *)(PCWSTR);
        HMODULE shell = GetModuleHandleW(L"shell32.dll");
        auto setAppId =
            shell ? reinterpret_cast<SetAppId>(GetProcAddress(shell, "SetCurrentProcessExplicitAppUserModelID"))
            : nullptr;
        if (setAppId) setAppId(L"NoMoreFood.PuTTYTab");

        job_.reset(CreateJobObjectW(nullptr, nullptr));

        // Register and create the top-level host window.
        WNDCLASSEXW windowClass{sizeof(windowClass)};
        windowClass.style = 0;
        windowClass.lpfnWndProc = WindowProc;
        windowClass.hInstance = instance_;
        windowClass.hIcon = LoadIconW(instance_, MAKEINTRESOURCEW(IDI_PUTTYTAB));
        windowClass.hIconSm = windowClass.hIcon;
        windowClass.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        windowClass.hbrBackground = nullptr;
        windowClass.lpszClassName = WindowClassName;
        if (!RegisterClassExW(&windowClass))
        {
            MessageBoxW(nullptr, ErrorText(L"Registering the PuTTYTab window").c_str(), WindowTitle,
                MB_OK | MB_ICONERROR);
            return false;
        }

        frame_ = CreateWindowExW(alwaysOnTop_ ? WS_EX_TOPMOST : 0, WindowClassName, WindowTitle,
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, CW_USEDEFAULT, CW_USEDEFAULT, 1100, 760,
            nullptr, nullptr, instance_, this);
        if (!frame_)
        {
            MessageBoxW(nullptr, ErrorText(L"Creating the PuTTYTab window").c_str(), WindowTitle, MB_OK | MB_ICONERROR);
            return false;
        }

        // Start shortcut and session monitoring before showing the interface.
        keyboardHook_ = SetWindowsHookExW(WH_KEYBOARD_LL, KeyboardProc, instance_, 0);
        if (!keyboardHook_)
        {
            MessageBoxW(frame_, ErrorText(L"Installing PuTTYTab input shortcuts").c_str(), WindowTitle,
                MB_OK | MB_ICONERROR);
            DestroyWindow(frame_);
            return false;
        }
        if (ReadBooleanSetting(ClickableUrlsSetting, false))
            mouseHook_ = SetWindowsHookExW(WH_MOUSE_LL, MouseProc, instance_, 0);
        if (!SetTimer(frame_, PollTimer, PollInterval, nullptr))
        {
            MessageBoxW(frame_, L"Unable to start PuTTYTab session monitoring.", WindowTitle, MB_OK | MB_ICONERROR);
            DestroyWindow(frame_);
            return false;
        }

        ShowWindow(frame_, showCommand);
        UpdateWindow(frame_);
        return true;
    }

    int Run(const std::wstring &initialArguments)
    {
        // Launch the requested session and pump host messages until shutdown.
        if (initialArguments.find_first_not_of(L" \t\r\n") != std::wstring::npos) Launch(initialArguments);

        MSG message{};
        while (GetMessageW(&message, nullptr, 0, 0) > 0)
        {
            if (search_.Translate(message)) continue;
            bool connectControl = IsConnectControl(message.hwnd);
            bool tabKey = message.message == WM_KEYDOWN && message.wParam == VK_TAB &&
                !(GetKeyState(VK_CONTROL) & 0x8000) && !(GetKeyState(VK_MENU) & 0x8000);
            if (connectControl && (tabKey || message.message == WM_SYSCHAR) && IsDialogMessageW(frame_, &message))
                continue;
            if (message.hwnd == connectButton_ && message.message == WM_KEYDOWN && message.wParam == VK_RETURN)
            {
                if (!(message.lParam & (1LL << 30))) ConnectFromBar();
                continue;
            }
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
        return static_cast<int>(message.wParam);
    }

  private:
    static App *current_;

    static LRESULT CALLBACK WindowProc(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
    {
        // Bind WM_NCCREATE to the owning App and forward subsequent host messages.
        App *app = reinterpret_cast<App *>(GetWindowLongPtrW(window, GWLP_USERDATA));
        if (message == WM_NCCREATE)
        {
            auto *create = reinterpret_cast<CREATESTRUCTW *>(lParam);
            app = reinterpret_cast<App *>(create->lpCreateParams);
            app->frame_ = window;
            SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(app));
        }
        return app ? app->HandleMessage(message, wParam, lParam) : DefWindowProcW(window, message, wParam, lParam);
    }

    static LRESULT CALLBACK KeyboardProc(int code, WPARAM wParam, LPARAM lParam)
    {
        if (code < 0 || !current_) return CallNextHookEx(nullptr, code, wParam, lParam);
        return current_->HandleKeyboard(code, wParam, *reinterpret_cast<KBDLLHOOKSTRUCT *>(lParam));
    }

    static LRESULT CALLBACK MouseProc(int code, WPARAM wParam, LPARAM lParam)
    {
        if (code >= 0 && current_) current_->HandleMouse(wParam, *reinterpret_cast<MSLLHOOKSTRUCT *>(lParam));
        return CallNextHookEx(nullptr, code, wParam, lParam);
    }

    static LRESULT CALLBACK TabProc(HWND window, UINT message, WPARAM wParam, LPARAM lParam, UINT_PTR, DWORD_PTR data)
    {
        return reinterpret_cast<App *>(data)->HandleTabMessage(window, message, wParam, lParam);
    }

    static LRESULT CALLBACK ConnectProc(HWND window, UINT message, WPARAM wParam, LPARAM lParam, UINT_PTR,
        DWORD_PTR data)
    {
        return reinterpret_cast<App *>(data)->HandleConnectMessage(window, message, wParam, lParam);
    }

    LRESULT HandleMessage(UINT message, WPARAM wParam, LPARAM lParam)
    {
        // Route host lifecycle, theming, commands, and session events.
        switch (message)
        {
        case WM_CREATE: return CreateControls() ? 0 : -1;
        case WM_ERASEBKGND:
        {
            RECT client{};
            GetClientRect(frame_, &client);
            FillRect(reinterpret_cast<HDC>(wParam), &client, theme::BackgroundBrush());
            return 1;
        }
        case WM_NCPAINT:
        case WM_NCACTIVATE:
        {
            LRESULT result = DefWindowProcW(frame_, message, wParam, lParam);
            PaintMenuSeparator();
            return result;
        }
        case WM_SETTINGCHANGE:
        case WM_SYSCOLORCHANGE:
            if (message == WM_SETTINGCHANGE || theme::IsSystemThemeChange(message, lParam))
            {
                theme::Refresh();
                theme::ApplyWindowTree(frame_);
                theme::ApplyControl(TabCtrl_GetToolTips(tabs_));
                theme::ApplyControl(connectList_);
                theme::ApplyMenuBar(frame_, menu_);
                UpdateTabMetrics();
                Layout();
                SyncScrollbar();
                return 0;
            }
            break;
        case WM_MENUCHAR:
        {
            HMENU menu = reinterpret_cast<HMENU>(lParam);
            if (menu != menu_) break;
            for (int index = 0; index < GetMenuItemCount(menu); ++index)
            {
                wchar_t label[64]{};
                GetMenuStringW(menu, index, label, static_cast<int>(std::size(label)), MF_BYPOSITION);
                const wchar_t *mnemonic = wcschr(label, L'&');
                if (mnemonic && std::towupper(mnemonic[1]) == std::towupper(LOWORD(wParam)))
                    return MAKELRESULT(index, MNC_EXECUTE);
            }
            return MAKELRESULT(0, MNC_IGNORE);
        }
        case WM_MEASUREITEM:
            if (theme::MeasureMenuItem(frame_, *reinterpret_cast<MEASUREITEMSTRUCT *>(lParam))) return TRUE;
            break;
        case WM_DRAWITEM:
            if (theme::DrawMenuItem(frame_, *reinterpret_cast<DRAWITEMSTRUCT *>(lParam))) return TRUE;
            break;
        case WM_CTLCOLORDLG:
        case WM_CTLCOLORSTATIC:
        case WM_CTLCOLORBTN:
        case WM_CTLCOLOREDIT:
        case WM_CTLCOLORLISTBOX:
            return reinterpret_cast<LRESULT>(
                theme::HandleCtlColor(message, reinterpret_cast<HDC>(wParam), reinterpret_cast<HWND>(lParam)));
        case WM_WINDOWPOSCHANGING:
        {
            // Let DefWindowProc enforce WM_GETMINMAXINFO before predicting the new client size.
            // Only widening can expose PuTTY's native scrollbar; frame changes wait for WM_SIZE.
            LRESULT result = DefWindowProcW(frame_, message, wParam, lParam);
            auto *position = reinterpret_cast<WINDOWPOS *>(lParam);
            RECT client{}, window{};
            if (!(position->flags & (SWP_NOSIZE | SWP_FRAMECHANGED)) && GetWindowRect(frame_, &window) &&
                position->cx > window.right - window.left && GetFrameClient(client))
            {
                SIZE target{client.right + (position->cx - (window.right - window.left)),
                    client.bottom + (position->cy - (window.bottom - window.top))};
                Layout(&target);
            }
            return result;
        }
        case WM_SIZE:
            if (wParam != SIZE_MINIMIZED) Layout();
            return 0;
        case WM_SETFOCUS: FocusCurrentSession(); return 0;
        case WM_SETCURSOR:
            if (LOWORD(lParam) == HTCLIENT && SetUrlCursor(reinterpret_cast<HWND>(wParam))) return TRUE;
            break;
        case WM_COMMAND:
            // Menu tracking pumps timers. Never apply a pending command to a replacement tab.
            if (!lParam && menuProcess_)
            {
                DWORD process = std::exchange(menuProcess_, 0);
                Session *session = CurrentSession();
                UINT command = LOWORD(wParam);
                if (command != IDM_FILE_NEW && command != IDM_FILE_ARGUMENTS && command != IDM_FILE_EXIT &&
                    command < IDM_SAVED_SESSION_FIRST && (!session || session->processId != process)) return 0;
            }
            if (LOWORD(wParam) == IDC_CONNECT_BUTTON && HIWORD(wParam) == BN_CLICKED) ConnectFromBar();
            else if (LOWORD(wParam) == IDC_CONNECT_SESSION &&
                (HIWORD(wParam) == CBN_EDITCHANGE || HIWORD(wParam) == CBN_SELCHANGE))
            {
                missingSession_.clear();
                if (HIWORD(wParam) == CBN_EDITCHANGE) AutoCompleteConnectBar();
            }
            else if (LOWORD(wParam) == IDC_CONNECT_SESSION &&
                (HIWORD(wParam) == CBN_SETFOCUS || HIWORD(wParam) == CBN_DROPDOWN))
                RefreshSavedSessions();
            else HandleCommand(LOWORD(wParam));
            return 0;
        case WM_VSCROLL:
            if (reinterpret_cast<HWND>(lParam) == scrollbar_)
            {
                HandleScrollbar(wParam);
                return 0;
            }
            break;
        case WM_NOTIFY: return HandleNotification(*reinterpret_cast<NMHDR *>(lParam));
        case WM_INITMENUPOPUP:
            if (HMENU menu = reinterpret_cast<HMENU>(wParam);
                menu == fileMenu_ || menu == sessionMenu_ || menu == viewMenu_)
            {
                Session *session = CurrentSession();
                menuProcess_ = session && menu != viewMenu_ ? session->processId : 0;
                BuildMenu(menu, session);
            }
            return 0;
        case WM_CONTEXTMENU:
            if (reinterpret_cast<HWND>(wParam) == page_ ||
                (reinterpret_cast<HWND>(wParam) == tabs_ && GET_X_LPARAM(lParam) == -1))
            {
                ShowTabContextMenu(GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam));
                return 0;
            }
            break;
        case WM_TIMER:
            if (wParam == PollTimer)
            {
                PollSessions();
                if (fullscreen_) UpdateFullscreenExit();
                Session *session = CurrentSession();
                search_.Update(session && session->attached && IsSessionTerminal(*session) ?
                    session->terminal : nullptr);
                if (mouseHook_)
                {
                    OpenClickedUrls();
                    UpdateUrlCursor();
                }
            }
            return 0;
        case WM_DPICHANGED:
        {
            auto *suggested = reinterpret_cast<RECT *>(lParam);
            SetWindowPos(frame_, nullptr, suggested->left, suggested->top, suggested->right - suggested->left,
                suggested->bottom - suggested->top, SWP_NOACTIVATE | SWP_NOZORDER);
            UpdateTabMetrics();
            theme::ApplyMenuBar(frame_, menu_);
            Layout();
            return 0;
        }
        case WM_GETMINMAXINFO:
        {
            auto *limits = reinterpret_cast<MINMAXINFO *>(lParam);
            UINT dpi = GetDpiForWindow(frame_);
            limits->ptMinTrackSize.x = MulDiv(480, dpi, USER_DEFAULT_SCREEN_DPI);
            limits->ptMinTrackSize.y = MulDiv(320, dpi, USER_DEFAULT_SCREEN_DPI);
            return 0;
        }
        case WmShortcut:
            if (lParam)
            {
                size_t index = SessionIndex(static_cast<DWORD>(lParam));
                if (index == sessions_.size()) return 0;
                ActivateSession(index, false);
            }
            HandleCommand(static_cast<UINT>(wParam));
            return 0;
        case WmActivateTab:
            if (size_t index = SessionIndex(static_cast<DWORD>(wParam)); index < sessions_.size())
                ActivateSession(index);
            return 0;
        case WmMenuMnemonic:
            if (fullscreen_) ToggleFullscreen();
            return DefWindowProcW(frame_, WM_SYSCOMMAND, SC_KEYMENU, static_cast<LPARAM>(wParam));
        case WmFocusConnectBar: FocusConnectBar(); return 0;
        case WmUpdateUrlCursor: UpdateUrlCursor(); return 0;
        case WM_QUERYENDSESSION: return TRUE;
        case WM_ENDSESSION:
            if (wParam) RequestCloseAll(true);
            return 0;
        case WM_CLOSE: BeginExit(); return 0;
        case WM_DESTROY:
            KillTimer(frame_, PollTimer);
            search_.Shutdown();
            RemovePropW(frame_, L"PuTTYTab.Exiting");
            if (tabs_) RemoveWindowSubclass(tabs_, TabProc, TabHostSubclass);
            if (connectEdit_) RemoveWindowSubclass(connectEdit_, ConnectProc, ConnectBarSubclass);
            DetachAll();
            PostQuitMessage(0);
            return 0;
        }
        return DefWindowProcW(frame_, message, wParam, lParam);
    }

    bool CreateControls()
    {
        // The Session menu is present only while the host has tabs.
        menu_ = CreateMenu();
        fileMenu_ = CreatePopupMenu();
        viewMenu_ = CreatePopupMenu();
        if (!menu_ || !fileMenu_ || !viewMenu_ ||
            !InsertTopMenu(menu_, 0, fileMenu_, L"&File") || !InsertTopMenu(menu_, 1, viewMenu_, L"&View"))
            return false;
        SetMenu(frame_, menu_);

        // Create the connect bar, tab host, terminal page, status bar, and fullscreen control.
        DWORD connectStyle = WS_CHILD | (connectBarVisible_ ? WS_VISIBLE : 0);
        connectLabel_ = CreateWindowExW(0, L"STATIC", L"Session / Host:", connectStyle | SS_CENTERIMAGE, 0, 0, 0, 0,
            frame_, nullptr, instance_, nullptr);
        connectCombo_ = CreateWindowExW(0, WC_COMBOBOXW, L"", connectStyle | WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWN |
            CBS_AUTOHSCROLL,
            0, 0, 0, 0, frame_,
            reinterpret_cast<HMENU>(static_cast<UINT_PTR>(IDC_CONNECT_SESSION)), instance_, nullptr);
        connectButton_ = CreateWindowExW(0, L"BUTTON", L"&Connect", connectStyle | WS_TABSTOP | BS_PUSHBUTTON, 0, 0,
            0, 0, frame_, reinterpret_cast<HMENU>(static_cast<UINT_PTR>(IDC_CONNECT_BUTTON)), instance_, nullptr);
        tabs_ = CreateWindowExW(0, WC_TABCONTROLW, L"", WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS |
            TCS_TOOLTIPS | TCS_FIXEDWIDTH, 0, 0, 0, 0, frame_, nullptr, instance_, nullptr);
        page_ = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS, 0, 0, 0,
            0, frame_, nullptr, instance_, nullptr);
        scrollbar_ = CreateWindowExW(0, L"SCROLLBAR", L"", WS_CHILD | WS_CLIPSIBLINGS | SBS_VERT, 0, 0, 0, 0, frame_,
            nullptr, instance_, nullptr);
        status_ =
            CreateWindowExW(0, STATUSCLASSNAMEW, L"", WS_CHILD | SBARS_SIZEGRIP | (statusVisible_ ? WS_VISIBLE : 0), 0,
            0, 0, 0, frame_, nullptr, instance_, nullptr);
        fullscreenExit_ =
            CreateWindowExW(WS_EX_TOPMOST, L"BUTTON", L"Exit Full Screen", WS_CHILD | BS_PUSHBUTTON, 0, 0, 0, 0, frame_,
            reinterpret_cast<HMENU>(static_cast<UINT_PTR>(IDM_VIEW_FULLSCREEN)), instance_, nullptr);
        COMBOBOXINFO comboInfo{sizeof(comboInfo)};
        if (connectCombo_) GetComboBoxInfo(connectCombo_, &comboInfo);
        connectEdit_ = comboInfo.hwndItem;
        connectList_ = comboInfo.hwndList;
        if (!connectLabel_ || !connectCombo_ || !connectEdit_ || !connectList_ || !connectButton_ || !tabs_ || !page_ ||
            !scrollbar_ || !status_ || !fullscreenExit_)
            return false;
        if (!SetWindowSubclass(tabs_, TabProc, TabHostSubclass, reinterpret_cast<DWORD_PTR>(this)) ||
            !SetWindowSubclass(connectEdit_, ConnectProc, ConnectBarSubclass, reinterpret_cast<DWORD_PTR>(this)))
            return false;

        UpdateTabMetrics();
        theme::ApplyWindowTree(frame_);
        HWND tabTooltips = TabCtrl_GetToolTips(tabs_);
        SetWindowLongPtrW(tabTooltips, GWL_STYLE, GetWindowLongPtrW(tabTooltips, GWL_STYLE) | TTS_NOPREFIX);
        theme::ApplyControl(tabTooltips);
        theme::ApplyControl(connectList_);
        SendMessageW(tabTooltips, TTM_SETMAXTIPWIDTH, 0,
            MulDiv(640, GetDpiForWindow(tabs_), USER_DEFAULT_SCREEN_DPI));
        theme::ApplyMenuBar(frame_, menu_);
        RefreshSavedSessions();
        UpdateStatus();
        return true;
    }

    void HandleCommand(UINT command)
    {
        // Resolve dynamic saved-session commands before dispatching fixed menu actions.
        if (exiting_ && (command == IDM_FILE_ARGUMENTS || command == IDM_FILE_DUPLICATE)) return;
        if (command >= IDM_SAVED_SESSION_FIRST && command <= IDM_SAVED_SESSION_LAST)
        {
            size_t index = command - IDM_SAVED_SESSION_FIRST;
            if (index >= savedMenuNames_.size() || exiting_) return;
            const auto &name = savedMenuNames_[index];
            if (RefreshSavedSessions() && FindSavedSession(name)) Launch(L"-load " + QuoteArgument(name));
            else MessageBoxW(frame_, L"Unable to open this saved session. Check the session name and try again.",
                WindowTitle, MB_OK | MB_ICONWARNING);
            return;
        }

        if (command >= IDM_TAB_COLOR_FIRST && command <= IDM_TAB_COLOR_FIRST + std::size(TabColors))
        {
            if (Session *session = CurrentSession())
                session->color = command == IDM_TAB_COLOR_FIRST ? CLR_INVALID :
                    TabColors[command - IDM_TAB_COLOR_FIRST - 1].color;
            RefreshTabs();
            return;
        }
        if (command >= IDM_GROUP_COLOR_FIRST && command <= IDM_GROUP_COLOR_FIRST + std::size(TabColors))
        {
            if (Session *session = CurrentSession(); session && session->group)
                session->group->color = command == IDM_GROUP_COLOR_FIRST ? CLR_INVALID :
                    TabColors[command - IDM_GROUP_COLOR_FIRST - 1].color;
            RefreshTabs();
            return;
        }
        if (command >= IDM_GROUP_FIRST && command <= IDM_GROUP_LAST)
        {
            size_t index = command - IDM_GROUP_FIRST;
            if (index < groups_.size()) AssignCurrentGroup(groups_[index]);
            return;
        }

        // Dispatch host actions and commands forwarded to the active PuTTY process.
        switch (command)
        {
        case IDM_FILE_NEW: Launch({}); break;
        case IDM_FILE_ARGUMENTS:
        {
            std::wstring arguments;
            if (DialogBoxParamW(instance_, MAKEINTRESOURCEW(IDD_COMMAND_LINE), frame_, TextDialogProc,
                reinterpret_cast<LPARAM>(&arguments)) == IDOK)
                Launch(arguments);
            break;
        }
        case IDM_FILE_DUPLICATE: ForwardToPutty(PuttyDuplicateSession); break;
        case IDM_FILE_CLOSE: RequestClose(CurrentIndex()); break;
        case IDM_FILE_CLOSE_OTHERS:
        {
            size_t current = CurrentIndex();
            for (size_t index = 0; index < sessions_.size(); ++index)
                if (index != current) RequestClose(index);
            break;
        }
        case IDM_FILE_CLOSE_ALL: RequestCloseAll(); break;
        case IDM_FILE_EXIT: BeginExit(); break;
        case IDM_SESSION_LOG: ForwardToPutty(PuttyShowLog); break;
        case IDM_SESSION_RECONFIGURE: ForwardToPutty(PuttyReconfigure); break;
        case IDM_SESSION_RESTART:
            if (Session *session = CurrentSession(); session && IsDisconnectedTerminal(*session))
                ForwardToPutty(PuttyRestart);
            break;
        case IDM_SESSION_FIND:
        case IDM_SESSION_FIND_NEXT:
        case IDM_SESSION_FIND_PREVIOUS:
            if (Session *session = CurrentSession(); session && session->attached && CanUseTerminal(session))
                search_.Open(instance_, frame_, session->terminal,
                    command == IDM_SESSION_FIND_NEXT ? 1 : command == IDM_SESSION_FIND_PREVIOUS ? -1 : 0);
            break;
        case IDM_GROUP_NONE: AssignCurrentGroup(nullptr); break;
        case IDM_GROUP_NEW: EditCurrentGroup(false); break;
        case IDM_GROUP_RENAME: EditCurrentGroup(true); break;
        case IDM_GROUP_GATHER:
            if (Session *session = CurrentSession(); session && session->group) GatherGroup(session->group);
            break;
        case IDM_GROUP_REMOVE:
            if (Session *session = CurrentSession(); session && session->group)
            {
                auto group = session->group;
                for (auto &member : sessions_)
                    if (member.group == group) member.group.reset();
                std::erase(groups_, group);
                RefreshTabs();
            }
            break;
        case IDM_SESSION_RENAME: RenameCurrentSession(); break;
        case IDM_SESSION_RESET_NAME:
        {
            // Restore the current tab to PuTTY's most recently observed title.
            size_t index = CurrentIndex();
            if (index < sessions_.size())
            {
                sessions_[index].customTitle.clear();
                SetSessionTitle(index, sessions_[index].detectedTitle);
            }
            break;
        }
        case IDM_SESSION_LOCK:
            if (Session *session = CurrentSession())
            {
                session->locked = !session->locked;
                UpdateTab(CurrentIndex());
            }
            UpdateStatus();
            break;
        case IDM_SESSION_MOVE_LEFT: MoveCurrentSession(-1); break;
        case IDM_SESSION_MOVE_RIGHT: MoveCurrentSession(1); break;
        case IDM_SESSION_COPY: ForwardToPutty(PuttyCopy); break;
        case IDM_SESSION_PASTE: ForwardToPutty(PuttyPaste); break;
        case IDM_SESSION_COPY_ALL: ForwardToPutty(PuttyCopyAll); break;
        case IDM_SESSION_CLEAR_SCROLLBACK: ForwardToPutty(PuttyClearScrollback); break;
        case IDM_SESSION_RESET: ForwardToPutty(PuttyReset); break;
        case IDM_SESSION_HELP: ForwardToPutty(PuttyHelp); break;
        case IDM_SESSION_ABOUT: ForwardToPutty(PuttyAbout); break;
        case IDM_VIEW_NEXT: CycleSession(1); break;
        case IDM_VIEW_PREVIOUS: CycleSession(-1); break;
        case IDM_VIEW_ALWAYS_ON_TOP:
        {
            bool enabled = !alwaysOnTop_;
            if (SetWindowPos(frame_, enabled ? HWND_TOPMOST : HWND_NOTOPMOST, 0, 0, 0, 0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE))
            {
                alwaysOnTop_ = enabled;
                WriteBooleanSetting(AlwaysOnTopSetting, enabled);
            }
            break;
        }
        case IDM_VIEW_FULLSCREEN: ToggleFullscreen(); break;
        case IDM_VIEW_STATUS_BAR:
            statusVisible_ = !statusVisible_;
            ShowWindow(status_, statusVisible_ && !fullscreen_ ? SW_SHOW : SW_HIDE);
            Layout();
            WriteBooleanSetting(StatusBarVisibleSetting, statusVisible_);
            break;
        case IDM_VIEW_CONNECT_BAR:
            connectBarVisible_ = !connectBarVisible_;
            ShowConnectBar(connectBarVisible_ && !fullscreen_);
            Layout();
            WriteBooleanSetting(ConnectBarVisibleSetting, connectBarVisible_);
            break;
        case IDM_VIEW_CLICKABLE_URLS:
            if (mouseHook_)
            {
                UnhookWindowsHookEx(mouseHook_);
                mouseHook_ = nullptr;
            }
            else if (!(mouseHook_ = SetWindowsHookExW(WH_MOUSE_LL, MouseProc, instance_, 0)))
            {
                MessageBoxW(frame_, ErrorText(L"Enabling clickable URLs").c_str(), WindowTitle, MB_OK | MB_ICONERROR);
                break;
            }
            urlClicks_.clear();
            pressedUrl_.clear();
            lastUrlProcess_ = 0;
            WriteBooleanSetting(ClickableUrlsSetting, mouseHook_ != nullptr);
            PostMessageW(frame_, WmUpdateUrlCursor, 0, 0);
            break;
        }
    }

    LRESULT HandleNotification(const NMHDR &notification)
    {
        // Supply unclipped live titles and state for tab tooltips.
        if (notification.hwndFrom == TabCtrl_GetToolTips(tabs_) && notification.code == TTN_GETDISPINFOW)
        {
            size_t index = notification.idFrom;
            if (index >= sessions_.size()) return 0;
            const Session &session = sessions_[index];
            tooltipText_ = session.title;
            if (session.group) tooltipText_ += L"\nGroup: " + session.group->name;
            COLORREF color = session.color != CLR_INVALID ? session.color :
                session.group ? session.group->color : CLR_INVALID;
            for (const auto &entry : TabColors)
            {
                if (entry.color != color) continue;
                std::wstring name = entry.name;
                std::erase(name, L'&');
                tooltipText_ += L"\nColor: " + name;
            }
            if (!session.customTitle.empty() && session.detectedTitle != session.customTitle)
                tooltipText_ += L"\nPuTTY title: " + session.detectedTitle;
            if (session.locked) tooltipText_ += L"\nLocked against accidental closure";
            reinterpret_cast<NMTTDISPINFOW *>(const_cast<NMHDR *>(&notification))->lpszText = tooltipText_.data();
            return 0;
        }

        // React to tab selection and pointer context-menu notifications.
        if (notification.hwndFrom != tabs_) return 0;
        if (notification.code == TCN_SELCHANGE) ActivateSession(CurrentIndex());
        else if (notification.code == NM_RCLICK)
        {
            POINT point{};
            GetCursorPos(&point);
            ShowTabContextMenu(point.x, point.y, true);
            return 1;
        }
        return 0;
    }

    void ShowTabContextMenu(int x, int y, bool onStrip = false)
    {
        // Position keyboard menus predictably or activate the tab beneath a pointer invocation.
        int tab = TabCtrl_GetCurSel(tabs_);
        if (x == -1 && y == -1)
        {
            RECT rectangle{};
            if (tab >= 0) TabCtrl_GetItemRect(tabs_, tab, &rectangle);
            POINT point{rectangle.left, rectangle.bottom};
            ClientToScreen(tabs_, &point);
            x = point.x;
            y = point.y;
        }
        else if (onStrip)
        {
            POINT point{x, y};
            ScreenToClient(tabs_, &point);
            tab = theme::TabAtPoint(tabs_, point);
            if (tab >= 0) ActivateSession(static_cast<size_t>(tab), false);
        }

        // Build a transient menu whose availability reflects the selected session.
        HMENU menu = CreatePopupMenu();
        Session *session = tab >= 0 ? CurrentSession() : nullptr;
        BuildMenu(menu, session);
        DWORD targetProcess = session ? session->processId : 0;
        UINT command = GetMenuItemCount(menu) > 0 ?
            TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, x, y, 0, frame_, nullptr) : 0;
        DestroyMenu(menu);
        if (command && command != IDM_FILE_NEW)
        {
            size_t index = SessionIndex(targetProcess);
            if (index < sessions_.size())
                ActivateSession(index, false);
            else command = 0;
        }
        if (command) HandleCommand(command);
        FocusCurrentSession();
    }

    LRESULT HandleTabMessage(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
    {
        // Track pointer gestures for native tab selection, drag ordering, and middle-click closure.
        if (message == WM_LBUTTONDOWN)
        {
            // Selecting a partial tab can scroll a different item under the pointer.
            POINT point{GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam)};
            int tab = theme::TabAtPoint(window, point);
            clickedProcess_ = tab >= 0 ? sessions_[tab].processId : 0;
            if (!clickedProcess_) return 0;
            LRESULT result = DefSubclassProc(window, message, wParam, lParam);
            draggedProcess_ = clickedProcess_;
            dragOrigin_ = point;
            draggingTab_ = false;
            return result;
        }
        if (message == WM_LBUTTONDBLCLK)
        {
            size_t index = SessionIndex(clickedProcess_);
            if (!clickedProcess_) Launch({});
            else if (index < sessions_.size())
            {
                ActivateSession(index, false);
                RenameCurrentSession();
            }
            return 0;
        }
        if (message == WM_MOUSEMOVE && draggedProcess_ && (wParam & MK_LBUTTON))
        {
            POINT point{GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam)};
            if (!draggingTab_)
            {
                UINT dpi = GetDpiForWindow(window);
                int horizontal = GetSystemMetricsForDpi(SM_CXDRAG, dpi);
                int vertical = GetSystemMetricsForDpi(SM_CYDRAG, dpi);
                if (point.x >= dragOrigin_.x - horizontal && point.x <= dragOrigin_.x + horizontal &&
                    point.y >= dragOrigin_.y - vertical && point.y <= dragOrigin_.y + vertical)
                    return DefSubclassProc(window, message, wParam, lParam);
                draggingTab_ = true;
                SetCapture(window);
            }

            int target = theme::TabAtPoint(window, point);
            size_t from = SessionIndex(draggedProcess_);
            if (from >= sessions_.size())
            {
                if (GetCapture() == window) ReleaseCapture();
                draggedProcess_ = 0;
                draggingTab_ = false;
                return 0;
            }
            if (target >= 0 && static_cast<size_t>(target) != from) MoveSession(from, static_cast<size_t>(target));
            return 0;
        }
        if (message == WM_LBUTTONUP)
        {
            if (draggingTab_ && GetCapture() == window) ReleaseCapture();
            draggedProcess_ = 0;
            draggingTab_ = false;
        }
        else if (message == WM_CAPTURECHANGED)
        {
            draggedProcess_ = 0;
            draggingTab_ = false;
            middleProcess_ = 0;
        }
        else if (message == WM_MBUTTONDOWN || message == WM_MBUTTONUP)
        {
            // Only close the session that received both ends of the middle click.
            int tab = theme::TabAtPoint(window, {GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam)});
            DWORD process = tab >= 0 ? sessions_[tab].processId : 0;
            if (message == WM_MBUTTONDOWN)
            {
                middleProcess_ = process;
                if (process) SetCapture(window);
            }
            else if (DWORD pressed = std::exchange(middleProcess_, 0))
            {
                if (GetCapture() == window) ReleaseCapture();
                if (pressed == process) RequestClose(static_cast<size_t>(tab));
            }
            return 0;
        }
        return DefSubclassProc(window, message, wParam, lParam);
    }

    LRESULT HandleConnectMessage(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
    {
        // Make Enter connect and Escape return directly to the active terminal.
        if (message == WM_KEYDOWN && wParam == VK_RETURN)
        {
            if (lParam & (1LL << 30)) return 0;
            ComboBox_ShowDropdown(connectCombo_, FALSE);
            ConnectFromBar();
            return 0;
        }
        if (message == WM_KEYDOWN && wParam == VK_ESCAPE)
        {
            if (lParam & (1LL << 30)) return 0;
            if (ComboBox_GetDroppedState(connectCombo_)) ComboBox_ShowDropdown(connectCombo_, FALSE);
            else FocusCurrentSession();
            return 0;
        }
        if (message == WM_CHAR && (wParam == L'\r' || wParam == L'\x1B')) return 0;
        bool insertion = message == WM_PASTE || (message == WM_CHAR && wParam >= L' ' && wParam != 0x7F);
        bool previous = std::exchange(completingConnectInput_, insertion);
        LRESULT result = DefSubclassProc(window, message, wParam, lParam);
        completingConnectInput_ = previous;
        return result;
    }

    void AutoCompleteConnectBar()
    {
        // Complete typed prefixes from the portable-aware saved-session list.
        if (autocompletingConnectBar_ || !completingConnectInput_) return;
        std::wstring typed = WindowText(connectCombo_);
        if (typed.empty()) return;
        DWORD selection = static_cast<DWORD>(SendMessageW(connectCombo_, CB_GETEDITSEL, 0, 0));
        if (LOWORD(selection) != HIWORD(selection) || HIWORD(selection) != typed.size()) return;
        auto match = std::ranges::find_if(savedSessions_, [&typed](const std::wstring &candidate)
            {
                return candidate.size() >= typed.size() &&
                    _wcsnicmp(candidate.c_str(), typed.c_str(), typed.size()) == 0;
            });
        if (match == savedSessions_.end() || match->size() == typed.size()) return;
        autocompletingConnectBar_ = true;
        SetWindowTextW(connectCombo_, match->c_str());
        SendMessageW(connectCombo_, CB_SETEDITSEL, 0, MAKELPARAM(typed.size(), match->size()));
        autocompletingConnectBar_ = false;
    }

    const std::wstring *FindSavedSession(const std::wstring &value) const
    {
        for (const auto &name : savedSessions_)
            if (_wcsicmp(name.c_str(), value.c_str()) == 0) return &name;
        return nullptr;
    }

    const std::wstring *ResolveSavedSession(std::wstring &value) const
    {
        // Prefer literal profile names before trimming pasted input for a second lookup.
        if (const auto *saved = FindSavedSession(value)) return saved;
        size_t first = value.find_first_not_of(L" \t\r\n");
        if (first == std::wstring::npos)
        {
            value.clear();
            return nullptr;
        }
        size_t end = value.find_last_not_of(L" \t\r\n") + 1;
        if (!first && end == value.size()) return nullptr;
        value = value.substr(first, end - first);
        return FindSavedSession(value);
    }

    void ConnectFromBar()
    {
        if (exiting_) return;

        // Resolve an exact saved-session name or pass a direct host to PuTTY.
        if (!RefreshSavedSessions())
        {
            MessageBoxW(frame_, L"Unable to refresh saved sessions. Check the session name and try again.",
                WindowTitle, MB_OK | MB_ICONERROR);
            return;
        }
        std::wstring value = WindowText(connectCombo_);
        const std::wstring *saved = ResolveSavedSession(value);
        if (value.empty())
        {
            MessageBeep(MB_ICONINFORMATION);
            return;
        }
        if (!missingSession_.empty())
        {
            MessageBoxW(frame_, L"This saved session is no longer available. Select another session or edit the host.",
                WindowTitle, MB_OK | MB_ICONWARNING);
            return;
        }
        std::wstring arguments = saved ? L"-load " + QuoteArgument(*saved) :
            value.starts_with(L'-') ? value : QuoteArgument(value);
        ComboBox_ShowDropdown(connectCombo_, FALSE);
        if (Launch(arguments)) SetWindowTextW(connectCombo_, L"");
    }

    bool IsConnectControl(HWND window) const
    {
        return window == connectButton_ || window == connectCombo_ || IsChild(connectCombo_, window);
    }

    void ShowConnectBar(bool visible)
    {
        // Close the popup and release the edit before hiding the row, even without a terminal.
        if (!visible)
        {
            ComboBox_ShowDropdown(connectCombo_, FALSE);
            if (IsConnectControl(GetFocus())) SetFocus(frame_);
        }
        for (HWND control : {connectLabel_, connectCombo_, connectButton_})
            ShowWindow(control, visible ? SW_SHOW : SW_HIDE);
    }

    void FocusConnectBar()
    {
        // Reveal and focus the connect bar from SecureCRT's familiar Alt+R shortcut.
        if (exiting_) return;
        if (fullscreen_) ToggleFullscreen();
        if (!connectBarVisible_)
        {
            connectBarVisible_ = true;
            ShowConnectBar(true);
            Layout();
            WriteBooleanSetting(ConnectBarVisibleSetting, true);
        }
        SetForegroundWindow(frame_);
        SetFocus(connectCombo_);
        ComboBox_ShowDropdown(connectCombo_, TRUE);
        SendMessageW(connectEdit_, EM_SETSEL, 0, -1);
    }

    void RenameCurrentSession()
    {
        // Edit a host-owned alias without losing PuTTY's live terminal title.
        Session *session = CurrentSession();
        if (!session) return;
        DWORD processId = session->processId;
        std::wstring name = session->customTitle.empty() ? session->title : session->customTitle;
        INT_PTR result = DialogBoxParamW(instance_, MAKEINTRESOURCEW(IDD_RENAME_TAB), frame_, TextDialogProc,
            reinterpret_cast<LPARAM>(&name));
        size_t index = SessionIndex(processId);
        if (index >= sessions_.size()) return;
        if (result != IDOK)
        {
            ActivateSession(index);
            return;
        }
        if (name.find_first_not_of(L" \t\r\n") == std::wstring::npos) name.clear();
        sessions_[index].customTitle = name;
        SetSessionTitle(index, name.empty() ? sessions_[index].detectedTitle : name);
        ActivateSession(index);
    }

    void BuildColorMenu(HMENU menu, bool groupColor)
    {
        Session *session = CurrentSession();
        UINT first = groupColor ? IDM_GROUP_COLOR_FIRST : IDM_TAB_COLOR_FIRST;
        COLORREF color = groupColor ? session->group->color : session->color;
        const wchar_t *defaultName = groupColor ? L"&None" :
            session->group ? L"&Default (Group Color)" : L"&Default";
        AppendMenuW(menu, MF_STRING, first, defaultName);
        UINT selected = first;
        for (size_t index = 0; index < std::size(TabColors); ++index)
        {
            UINT command = first + static_cast<UINT>(index) + 1;
            AppendMenuW(menu, MF_STRING, command, TabColors[index].name);
            SetMenuColor(menu, command, TabColors[index].color);
            if (color == TabColors[index].color) selected = command;
        }
        CheckMenuRadioItem(menu, first, first + static_cast<UINT>(std::size(TabColors)), selected, MF_BYCOMMAND);
    }

    void BuildGroupMenu(HMENU menu)
    {
        auto group = CurrentSession()->group;
        if (group) AppendMenuW(menu, MF_STRING, IDM_GROUP_NONE, L"No &Group");
        AppendMenuW(menu, MF_STRING, IDM_GROUP_NEW, L"&New Group...");
        if (group)
        {
            AppendMenuW(menu, MF_STRING, IDM_GROUP_RENAME, L"&Rename Group...");
            HMENU colorMenu = CreatePopupMenu();
            BuildColorMenu(colorMenu, true);
            AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(colorMenu), L"Group &Color");
            if (std::ranges::count(sessions_, group, &Session::group) > 1)
                AppendMenuW(menu, MF_STRING, IDM_GROUP_GATHER, L"Gather &Tabs");
            AppendMenuW(menu, MF_STRING, IDM_GROUP_REMOVE, L"&Ungroup This Group");
        }
        if (groups_.empty()) return;
        AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
        for (size_t index = 0; index < groups_.size(); ++index)
        {
            std::wstring label = EscapeLabel(groups_[index]->name);
            AppendMenuW(menu, MF_STRING | (groups_[index] == group ? MF_CHECKED : 0),
                IDM_GROUP_FIRST + index, label.c_str());
            SetMenuColor(menu, IDM_GROUP_FIRST + static_cast<UINT>(index), groups_[index]->color);
        }
    }

    void SetMenuColor(HMENU menu, UINT command, COLORREF color)
    {
        for (size_t index = 0; index < std::size(TabColors); ++index)
        {
            if (TabColors[index].color != color || !colorSwatches_[index]) continue;
            MENUITEMINFOW item{sizeof(item)};
            item.fMask = MIIM_BITMAP;
            item.hbmpItem = reinterpret_cast<HBITMAP>(colorSwatches_[index].get());
            SetMenuItemInfoW(menu, command, FALSE, &item);
            return;
        }
    }

    void EditCurrentGroup(bool rename)
    {
        Session *session = CurrentSession();
        if (!session || (rename && !session->group)) return;
        DWORD processId = session->processId;
        auto group = rename ? session->group : nullptr;
        std::wstring name = group ? group->name : L"";
        for (;;)
        {
            INT_PTR result = DialogBoxParamW(instance_,
                MAKEINTRESOURCEW(rename ? IDD_RENAME_GROUP : IDD_NEW_GROUP), frame_, TextDialogProc,
                reinterpret_cast<LPARAM>(&name));
            size_t index = SessionIndex(processId);
            if (index >= sessions_.size()) return;
            ActivateSession(index);
            if (result != IDOK) return;
            size_t first = name.find_first_not_of(L" \t\r\n");
            if (first != std::wstring::npos)
                name = name.substr(first, name.find_last_not_of(L" \t\r\n") - first + 1);
            if (first == std::wstring::npos || name.size() > 64 || name.find_first_of(L"\t\r\n") != std::wstring::npos)
            {
                MessageBoxW(frame_, L"Enter a group name of 1 to 64 characters on one line.",
                    WindowTitle, MB_OK | MB_ICONINFORMATION);
                continue;
            }
            auto existing = std::ranges::find_if(groups_, [&name](const auto &candidate)
                { return _wcsicmp(candidate->name.c_str(), name.c_str()) == 0; });
            if (rename && existing != groups_.end() && *existing != group)
            {
                MessageBoxW(frame_, L"A group with that name already exists.", WindowTitle, MB_OK | MB_ICONINFORMATION);
                continue;
            }
            if (rename) group->name = name;
            else if (existing != groups_.end()) group = *existing;
            else
            {
                if (groups_.size() >= IDM_GROUP_LAST - IDM_GROUP_FIRST + 1)
                {
                    MessageBoxW(frame_, L"Unable to create any more tab groups.", WindowTitle, MB_OK | MB_ICONERROR);
                    return;
                }
                group = std::make_shared<TabGroup>(name, TabColors[groups_.size() % std::size(TabColors)].color);
                groups_.push_back(group);
            }
            AssignCurrentGroup(group);
            return;
        }
    }

    void AssignCurrentGroup(std::shared_ptr<TabGroup> group)
    {
        Session *session = CurrentSession();
        if (!session) return;
        session->group = group;
        if (group) GatherGroup(group);
        else RefreshTabs();
    }

    void GatherGroup(std::shared_ptr<TabGroup> group)
    {
        Session *session = CurrentSession();
        if (!session || !group) return;
        DWORD activeProcess = session->processId;
        auto member = [&group](const Session &candidate) { return candidate.group == group; };
        auto first = std::ranges::find_if(sessions_, member);
        std::stable_partition(first, sessions_.end(), member);
        TabCtrl_SetCurSel(tabs_, static_cast<int>(SessionIndex(activeProcess)));
        RefreshTabs();
    }

    void RefreshTabs()
    {
        for (size_t index = 0; index < sessions_.size(); ++index) UpdateTab(index);
        ActivateSession(CurrentIndex(), false);
    }

    void MoveCurrentSession(int direction)
    {
        size_t current = CurrentIndex();
        if (current >= sessions_.size()) return;
        if (direction < 0 && current > 0) MoveSession(current, current - 1);
        else if (direction > 0 && current + 1 < sessions_.size()) MoveSession(current, current + 1);
    }

    void MoveSession(size_t from, size_t to)
    {
        // Reorder the tab model while keeping the selected terminal process active.
        if (from >= sessions_.size() || to >= sessions_.size() || from == to) return;
        Session *active = CurrentSession();
        DWORD activeProcess = active ? active->processId : 0;
        if (from < to)
            std::ranges::rotate(sessions_.begin() + from, sessions_.begin() + from + 1, sessions_.begin() + to + 1);
        else
            std::ranges::rotate(sessions_.begin() + to, sessions_.begin() + from, sessions_.begin() + from + 1);

        // Refresh only the tab labels affected by the move.
        size_t first = std::min(from, to);
        size_t last = std::max(from, to);
        for (size_t index = first; index <= last; ++index)
            UpdateTab(index);
        size_t selected = activeProcess ? SessionIndex(activeProcess) : to;
        TabCtrl_SetCurSel(tabs_, static_cast<int>(selected));
        LayoutChildren();
        SetSessionTitle(selected, sessions_[selected].title);
        UpdateStatus();
    }

    bool Launch(const std::wstring &arguments)
    {
        // Resolve and quote the sibling PuTTY executable with caller-supplied arguments.
        if (exiting_) return false;
        DWORD attributes = GetFileAttributesW(puttyPath_.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY))
        {
            std::wstring message = L"PuTTYTab could not find its sibling executable:\n\n" + puttyPath_;
            MessageBoxW(frame_, message.c_str(), WindowTitle, MB_OK | MB_ICONERROR);
            return false;
        }
        std::wstring commandLine = QuoteArgument(puttyPath_);
        if (!arguments.empty()) commandLine += L" " + arguments;
        std::vector<wchar_t> mutableCommand(commandLine.begin(), commandLine.end());
        mutableCommand.push_back(L'\0');

        // Start PuTTY hidden and suspend it until it joins the session-tracking job.
        STARTUPINFOW startup{sizeof(startup)};
        startup.lpTitle = const_cast<wchar_t *>(WindowClassName);
        startup.dwFlags = STARTF_USESHOWWINDOW;
        startup.wShowWindow = SW_HIDE;
        PROCESS_INFORMATION processInfo{};
        if (!CreateProcessW(puttyPath_.c_str(), mutableCommand.data(), nullptr, nullptr, FALSE,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT, nullptr, nullptr, &startup, &processInfo))
        {
            MessageBoxW(frame_, ErrorText(L"Starting putty.exe").c_str(), WindowTitle, MB_OK | MB_ICONERROR);
            return false;
        }

        UniqueHandle process(processInfo.hProcess);
        UniqueHandle thread(processInfo.hThread);
        if (job_ && !AssignProcessToJobObject(job_.get(), processInfo.hProcess))
        {
            job_.reset();
            MessageBoxW(frame_,
                L"Automatic tracking of sessions duplicated by PuTTY is unavailable. Those "
                L"sessions may open in separate windows.", WindowTitle, MB_OK | MB_ICONWARNING);
        }

        if (ResumeThread(processInfo.hThread) == static_cast<DWORD>(-1))
        {
            MessageBoxW(frame_, ErrorText(L"Starting putty.exe").c_str(), WindowTitle, MB_OK | MB_ICONERROR);
            TerminateProcess(processInfo.hProcess, ERROR_PROCESS_ABORTED);
            return false;
        }

        // Hand off focus now so a later attachment can respect a return to the Connect Bar.
        if (IsConnectControl(GetFocus())) SetFocus(tabs_);
        AddSession(processInfo.dwProcessId, std::move(process));
        return true;
    }

    void AddSession(DWORD processId, UniqueHandle process)
    {
        // Add a tracked PuTTY process to the tab model and activate it.
        if (SessionIndex(processId) != sessions_.size()) return;
        Session session{.processId = processId, .process = std::move(process), .closing = exiting_};

        TCITEMW item{};
        item.mask = TCIF_TEXT | TCIF_PARAM;
        item.pszText = session.title.data();
        item.lParam = CLR_INVALID;
        int index = TabCtrl_InsertItem(tabs_, static_cast<int>(sessions_.size()), &item);
        if (index < 0) return;
        sessions_.push_back(std::move(session));
        if (!sessionMenu_)
        {
            sessionMenu_ = CreatePopupMenu();
            InsertTopMenu(menu_, 1, sessionMenu_, L"&Session");
            DrawMenuBar(frame_);
        }
        Layout();
        ActivateSession(sessions_.size() - 1);
        UpdateStatus();
    }

    void AdoptJobProcesses()
    {
        if (!job_) return;

        // Adopt PuTTY-created sibling processes from the job as new tabs.
        std::array<ULONG_PTR, sizeof(JOBOBJECT_BASIC_PROCESS_ID_LIST) / sizeof(ULONG_PTR) + 1024> buffer{};
        auto *processes = reinterpret_cast<JOBOBJECT_BASIC_PROCESS_ID_LIST *>(buffer.data());
        if (!QueryInformationJobObject(job_.get(), JobObjectBasicProcessIdList, processes,
            static_cast<DWORD>(sizeof(buffer)), nullptr))
            return;
        for (DWORD index = 0; index < processes->NumberOfProcessIdsInList; ++index)
        {
            DWORD processId = static_cast<DWORD>(processes->ProcessIdList[index]);
            if (processId == GetCurrentProcessId() || SessionIndex(processId) != sessions_.size()) continue;

            UniqueHandle process(OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processId));
            if (!process) continue;

            // Only the sibling executable can match, including the terminating null.
            std::wstring imagePath(puttyPath_.size() + 1, L'\0');
            DWORD length = static_cast<DWORD>(imagePath.size());
            if (!QueryFullProcessImageNameW(process.get(), 0, imagePath.data(), &length) ||
                _wcsicmp(imagePath.c_str(), puttyPath_.c_str()) != 0)
                continue;

            AddSession(processId, std::move(process));
        }
    }

    void PollSessions()
    {
        AdoptJobProcesses();

        // Enumerate desktop windows once for all tracked sessions.
        std::vector<ProcessWindows> windows;
        windows.reserve(sessions_.size());
        for (const auto &session : sessions_) windows.push_back({session.processId});
        std::span targets(windows);
        if (!targets.empty()) EnumWindows(FindProcessWindows, reinterpret_cast<LPARAM>(&targets));
        std::vector<size_t> finished;
        bool exitCancelled = false;

        // Refresh each tracked PuTTY process, dialog, terminal, and tab title.
        for (size_t index = 0; index < sessions_.size(); ++index)
        {
            Session &session = sessions_[index];
            DWORD exitCode = 0;
            if (!GetExitCodeProcess(session.process.get(), &exitCode) || exitCode != STILL_ACTIVE)
            {
                finished.push_back(index);
                continue;
            }

            if (session.terminal && !IsSessionTerminal(session))
            {
                session.terminal = nullptr;
                session.attached = false;
                session.frameRefreshPending = false;
                session.hasScrollbar = false;
                session.scrollbarMissingSince = 0;
            }
            const auto &detected = windows[index];
            if (!session.terminal && detected.terminal)
            {
                session.terminal = detected.terminal;
                session.closeRequestedAt = 0;
            }
            if (!session.closing && session.terminal && !session.attached && !session.attachFailed &&
                !IsHungAppWindow(session.terminal) && WaitForInputIdle(session.process.get(), 0) == 0)
                Attach(session);

            // Wait for a usable close target, and allow a cancelled confirmation to be retried.
            HWND target = session.terminal ? session.terminal :
                detected.dialog ? detected.dialog : detected.visible;
            bool closeCancelled = false;
            if (session.closing && target)
            {
                if (!session.closeRequestedAt) PostClose(session, target);
                else if (!IsWindowEnabled(target)) session.closeBlocked = true;
                else if (!IsHungAppWindow(target))
                    closeCancelled = session.closeBlocked ||
                        GetTickCount64() - session.closeRequestedAt >= CloseRequestTimeout;
            }
            if (closeCancelled)
            {
                session.closing = false;
                session.closeBlocked = false;
                session.closeRequestedAt = 0;
                exitCancelled = true;
            }
            if (target)
            {
                std::wstring title = WindowText(target);
                if (!title.empty() && title != session.detectedTitle) SetDetectedTitle(index, title);
            }

            if (detected.dialog && GetForegroundWindow() == detected.dialog && index != CurrentIndex())
                ActivateSession(index, false);
            if (session.attached) EnsureEmbedded(session);
        }

        // Remove completed sessions and resolve any pending host exit.
        for (auto iterator = finished.rbegin(); iterator != finished.rend(); ++iterator) RemoveSession(*iterator);
        if (exitCancelled && exiting_) SetExiting(false);
        if (exiting_ && sessions_.empty()) DestroyWindow(frame_);
        else
        {
            SyncScrollbar();
            UpdateStatus(windows);
        }
    }

    bool Attach(Session &session)
    {
        // Preserve focus when the host or PuTTY currently owns user interaction.
        HWND foreground = GetForegroundWindow();
        DWORD foregroundProcess = 0;
        if (foreground) GetWindowThreadProcessId(foreground, &foregroundProcess);
        bool restoreFocus = foreground && !IsConnectControl(GetFocus()) &&
            (foreground == frame_ || IsChild(frame_, foreground) || foregroundProcess == session.processId);

        // Hide the native frame before reparenting can expose it.
        ShowWindow(session.terminal, SW_HIDE);

        // Preserve enough top-level state to detach PuTTY safely if the host exits.
        GetWindowRect(session.terminal, &session.originalRect);
        session.originalStyle = GetWindowLongPtrW(session.terminal, GWL_STYLE);
        session.originalExtendedStyle = GetWindowLongPtrW(session.terminal, GWL_EXSTYLE);
        session.hasScrollbar = HasVisibleScrollbar(session.terminal);
        session.scrollbarMissingSince = 0;
        LONG_PTR style = (session.originalStyle & ~WS_POPUP) | WS_CHILD | WS_CLIPSIBLINGS;
        LONG_PTR extendedStyle = session.originalExtendedStyle & ~(WS_EX_APPWINDOW | WS_EX_TOPMOST);
        bool stylesChanged = SetWindowLongPtrValue(session.terminal, GWL_STYLE, style) &&
            SetWindowLongPtrValue(session.terminal, GWL_EXSTYLE, extendedStyle);
        SetLastError(ERROR_SUCCESS);
        HWND previousParent = stylesChanged ? SetParent(session.terminal, page_) : nullptr;
        if (!stylesChanged || (!previousParent && GetLastError() != ERROR_SUCCESS))
        {
            SetWindowLongPtrW(session.terminal, GWL_STYLE, session.originalStyle);
            SetWindowLongPtrW(session.terminal, GWL_EXSTYLE, session.originalExtendedStyle);
            session.hasScrollbar = false;
            session.scrollbarMissingSince = 0;
            session.attachFailed = true;
            ShowWindowAsync(session.terminal, SW_SHOW);
            SetDetectedTitle(SessionIndex(session.processId), WindowText(session.terminal) + L" (separate window)");
            return false;
        }
        session.originalParent = previousParent;
        session.attached = true;
        session.frameRefreshPending = true;
        Layout();
        if (CurrentSession() == &session && restoreFocus) FocusCurrentSession();
        return true;
    }

    void EnsureEmbedded(Session &session)
    {
        // Correct PuTTY scrollbar, visibility, and geometry drift while embedded.
        if (!session.attached || !IsSessionTerminal(session)) return;
        bool hasScrollbar = HasVisibleScrollbar(session.terminal);
        ULONGLONG now = GetTickCount64();
        // Keep the proxy through transient style changes while PuTTY rebuilds its non-client scrollbar.
        if (hasScrollbar) session.scrollbarMissingSince = 0;
        else if (session.hasScrollbar && !session.scrollbarMissingSince) session.scrollbarMissingSince = now;
        if (!hasScrollbar && session.hasScrollbar && now - session.scrollbarMissingSince < ScrollbarHideDelay)
            hasScrollbar = true;
        if (session.hasScrollbar != hasScrollbar)
        {
            session.hasScrollbar = hasScrollbar;
            if (CurrentSession() == &session) Layout();
            return;
        }
        if (CurrentSession() == &session) PositionEmbedded(session, false);
        else if (IsWindowVisible(session.terminal)) ShowWindowAsync(session.terminal, SW_HIDE);
    }

    bool GetFrameClient(RECT &client) const
    {
        return frame_ && !IsIconic(frame_) && GetClientRect(frame_, &client) && !IsRectEmpty(&client);
    }

    void PositionEmbedded(Session &session, bool bringToTop, const SIZE *targetSize = nullptr)
    {
        // Polling can bypass Layout and see the old page size while the frame is collapsed.
        RECT client{};
        if (!GetFrameClient(client)) return;

        // Match PuTTY's adjusted outer window bounds to the tab page.
        RECT desired{}, windowRect{};
        if (targetSize)
        {
            desired.right = targetSize->cx;
            desired.bottom = targetSize->cy;
        }
        else if (!GetClientRect(page_, &desired)) return;
        if (IsRectEmpty(&desired)) return;
        if (IsIconic(session.terminal) || IsZoomed(session.terminal))
        {
            // Restore only the selected terminal, without taking focus from the host.
            if (!targetSize) ShowWindowAsync(session.terminal, SW_SHOWNOACTIVATE);
            return;
        }
        if (!GetWindowRect(session.terminal, &windowRect)) return;
        UINT dpi = GetDpiForWindow(session.terminal);
        LONG_PTR style = GetWindowLongPtrW(session.terminal, GWL_STYLE);
        if (!AdjustWindowRectExForDpi(&desired, static_cast<DWORD>(style), FALSE,
            static_cast<DWORD>(GetWindowLongPtrW(session.terminal, GWL_EXSTYLE)), dpi)) return;
        if (session.hasScrollbar) desired.right += GetSystemMetricsForDpi(SM_CXVSCROLL, dpi);
        MapWindowPoints(nullptr, page_, reinterpret_cast<POINT *>(&windowRect), 2);
        bool moved = !EqualRect(&windowRect, &desired);
        if (moved && session.hasScrollbar) session.scrollbarMissingSince = 0;
        if (!moved && IsWindowVisible(session.terminal) && !bringToTop && !session.frameRefreshPending) return;
        UINT flags = SWP_NOACTIVATE | SWP_NOSENDCHANGING | SWP_SHOWWINDOW;
        if (!bringToTop) flags |= SWP_NOZORDER;
        if (session.frameRefreshPending) flags |= SWP_FRAMECHANGED;
        if (IsHungAppWindow(session.terminal)) flags |= SWP_ASYNCWINDOWPOS;
        if (SetWindowPos(session.terminal, bringToTop ? HWND_TOP : nullptr, desired.left, desired.top,
            desired.right - desired.left, desired.bottom - desired.top, flags))
            session.frameRefreshPending = false;
    }

    bool Detach(Session &session)
    {
        if (!session.attached) return true;
        if (!IsSessionTerminal(session))
        {
            session.attached = false;
            session.frameRefreshPending = false;
            return true;
        }

        // Restore PuTTY's original parent, styles, and top-level placement as one transaction.
        ShowWindowAsync(session.terminal, SW_HIDE);
        SetLastError(ERROR_SUCCESS);
        HWND previousParent = SetParent(session.terminal, session.originalParent);
        if (!previousParent && GetLastError() != ERROR_SUCCESS)
        {
            if (CurrentSession() == &session) ShowWindowAsync(session.terminal, SW_SHOW);
            return false;
        }
        constexpr LONG_PTR styleMask = WS_POPUP | WS_CHILD | WS_CLIPSIBLINGS;
        constexpr LONG_PTR extendedStyleMask = WS_EX_APPWINDOW | WS_EX_TOPMOST;
        LONG_PTR restoredStyle = GetWindowLongPtrW(session.terminal, GWL_STYLE) & ~styleMask;
        LONG_PTR restoredExtendedStyle = GetWindowLongPtrW(session.terminal, GWL_EXSTYLE) & ~extendedStyleMask;
        restoredStyle |= session.originalStyle & styleMask;
        restoredExtendedStyle |= session.originalExtendedStyle & extendedStyleMask;
        bool styleRestored = SetWindowLongPtrValue(session.terminal, GWL_STYLE, restoredStyle) &&
            SetWindowLongPtrValue(session.terminal, GWL_EXSTYLE, restoredExtendedStyle);
        bool positionRestored =
            SetWindowPos(session.terminal, nullptr, session.originalRect.left, session.originalRect.top,
            session.originalRect.right - session.originalRect.left,
            session.originalRect.bottom - session.originalRect.top,
            SWP_ASYNCWINDOWPOS | SWP_FRAMECHANGED | SWP_NOACTIVATE | SWP_NOZORDER) != FALSE;
        bool parentRestored = GetAncestor(session.terminal, GA_PARENT) == session.originalParent;
        bool valuesRestored =
            ((GetWindowLongPtrW(session.terminal, GWL_STYLE) ^ session.originalStyle) & styleMask) == 0 &&
            ((GetWindowLongPtrW(session.terminal, GWL_EXSTYLE) ^ session.originalExtendedStyle) & extendedStyleMask) ==
            0;
        if (!styleRestored || !positionRestored || !parentRestored || !valuesRestored)
        {
            // Re-embed the terminal if any part of restoration was incomplete.
            LONG_PTR style = (GetWindowLongPtrW(session.terminal, GWL_STYLE) & ~WS_POPUP) | WS_CHILD | WS_CLIPSIBLINGS;
            LONG_PTR extendedStyle =
                GetWindowLongPtrW(session.terminal, GWL_EXSTYLE) & ~(WS_EX_APPWINDOW | WS_EX_TOPMOST);
            bool rollbackStyle = SetWindowLongPtrValue(session.terminal, GWL_STYLE, style) &&
                SetWindowLongPtrValue(session.terminal, GWL_EXSTYLE, extendedStyle);
            SetLastError(ERROR_SUCCESS);
            SetParent(session.terminal, page_);
            bool rollbackParent = GetParent(session.terminal) == page_;
            bool rollbackValues = (GetWindowLongPtrW(session.terminal, GWL_STYLE) & WS_CHILD) != 0 &&
                (GetWindowLongPtrW(session.terminal, GWL_EXSTYLE) & extendedStyleMask) == 0;
            session.attached = rollbackStyle && rollbackParent && rollbackValues;
            if (session.attached)
            {
                session.frameRefreshPending = true;
                if (CurrentSession() == &session) PositionEmbedded(session, true);
            }
            else
            {
                session.frameRefreshPending = false;
                session.attachFailed = true;
                ShowWindowAsync(session.terminal, SW_SHOW);
            }
            return false;
        }
        ShowWindowAsync(session.terminal, SW_SHOW);
        session.attached = false;
        session.frameRefreshPending = false;
        return true;
    }

    bool DetachAll()
    {
        bool detached = true;
        for (auto &session : sessions_)
            if (!Detach(session)) detached = false;
        return detached;
    }

    void Layout(const SIZE *targetSize = nullptr)
    {
        if (!tabs_ || !page_ || !status_) return;
        RECT client{};
        if (!targetSize && !GetFrameClient(client)) return;
        int width = targetSize ? targetSize->cx : client.right;
        int height = targetSize ? targetSize->cy : client.bottom;
        if (width <= 0 || height <= 0) return;
        UINT dpi = GetDpiForWindow(frame_);
        int gap = MulDiv(6, dpi, USER_DEFAULT_SCREEN_DPI);
        int buttonPadding = MulDiv(24, dpi, USER_DEFAULT_SCREEN_DPI);
        Session *session = CurrentSession();
        int scrollbarWidth = session && session->attached && session->hasScrollbar && IsSessionTerminal(*session)
            ? GetSystemMetricsForDpi(SM_CXVSCROLL, GetDpiForWindow(session->terminal)) : 0;
        if (!fullscreen_) ShowWindow(fullscreenExit_, SW_HIDE);

        // Apply each layout as one compositor-visible window-position transaction.
        std::array<WINDOWPOS, 6> placements{};
        size_t placementCount = 0;
        HDWP layout = BeginDeferWindowPos(6);
        auto move = [&](HWND window, int left, int top, int childWidth, int childHeight, bool reorder = false,
            HWND insertAfter = HWND_TOP)
        {
            UINT flags = SWP_NOACTIVATE | (reorder ? 0 : SWP_NOZORDER);
            placements[placementCount++] = {window, insertAfter, left, top, childWidth, childHeight, flags};
            if (layout)
                layout = DeferWindowPos(layout, window, insertAfter, left, top, childWidth, childHeight, flags);
        };
        // Reserve and preposition the proxy strip outside the clipped terminal page.
        auto moveScrollbar = [&](const RECT &page, HWND insertAfter)
        {
            if (!scrollbarWidth) return;
            move(scrollbar_, page.right, page.top, scrollbarWidth,
                std::max(0L, page.bottom - page.top), true, insertAfter);
        };
        auto commit = [&]()
        {
            if (layout && EndDeferWindowPos(layout)) return;
            for (size_t index = 0; index < placementCount; ++index)
            {
                const WINDOWPOS &position = placements[index];
                SetWindowPos(position.hwnd, position.hwndInsertAfter, position.x, position.y, position.cx, position.cy,
                    position.flags);
            }
        };
        // Resize the terminal before expanding its parent keeps the clipped native scrollbar outside the page.
        auto prepositionTerminal = [&](const RECT &page)
        {
            RECT current{};
            SIZE target{page.right - page.left, page.bottom - page.top};
            if (!session || !session->attached || !IsSessionTerminal(*session) ||
                !GetClientRect(page_, &current) || target.cx <= current.right)
                return;
            PositionEmbedded(*session, false, &target);
        };

        // Give the terminal the fullscreen client area except for its host-owned scrollbar strip.
        if (fullscreen_)
        {
            RECT page{0, 0, std::max(0, width - scrollbarWidth), height};
            move(page_, page.left, page.top, page.right - page.left, page.bottom - page.top, true);
            moveScrollbar(page, HWND_TOP);
            SIZE text = MeasureControlText(fullscreenExit_, WindowText(fullscreenExit_), 0);
            int buttonWidth = std::max(MulDiv(116, dpi, USER_DEFAULT_SCREEN_DPI),
                static_cast<int>(text.cx) + buttonPadding);
            int buttonHeight = std::max(MulDiv(26, dpi, USER_DEFAULT_SCREEN_DPI),
                static_cast<int>(text.cy) + MulDiv(8, dpi, USER_DEFAULT_SCREEN_DPI));
            move(fullscreenExit_, std::max(0L, page.right - buttonWidth - gap), 0,
                buttonWidth, buttonHeight, true);
            prepositionTerminal(page);
            commit();
            LayoutChildren();
            return;
        }

        // Lay out the optional connect bar, standard tab page, and multipart status bar.
        int statusHeight = 0;
        if (statusVisible_)
        {
            SendMessageW(status_, WM_SIZE, 0, 0);
            RECT statusRect{};
            GetWindowRect(status_, &statusRect);
            statusHeight = statusRect.bottom - statusRect.top;
        }
        int connectHeight = 0;
        if (connectBarVisible_)
        {
            SIZE labelText = MeasureControlText(connectLabel_, WindowText(connectLabel_));
            SIZE buttonText = MeasureControlText(connectButton_, WindowText(connectButton_), 0);
            SIZE inputText = MeasureControlText(connectCombo_, L"example.com");
            RECT comboRect{};
            GetWindowRect(connectCombo_, &comboRect);
            int comboHeight = comboRect.bottom - comboRect.top;
            int labelWidth = labelText.cx;
            int buttonWidth = std::max(MulDiv(76, dpi, USER_DEFAULT_SCREEN_DPI),
                static_cast<int>(buttonText.cx) + buttonPadding);
            int controlHeight = std::max(comboHeight,
                static_cast<int>(buttonText.cy) + MulDiv(8, dpi, USER_DEFAULT_SCREEN_DPI));
            int minimumInputWidth = inputText.cx + GetSystemMetricsForDpi(SM_CXVSCROLL, dpi) + gap * 2;
            bool wrapLabel = width < labelWidth + minimumInputWidth + buttonWidth + gap * 4;
            int controlTop = wrapLabel ? gap * 2 + labelText.cy : gap;
            int comboLeft = wrapLabel ? gap : labelWidth + gap * 2;
            int comboWidth = std::max(0, width - comboLeft - buttonWidth - gap * 2);
            int dropdownHeight = std::max(MulDiv(240, dpi, USER_DEFAULT_SCREEN_DPI), controlHeight * 8);
            connectHeight = controlTop + controlHeight + gap;
            move(connectLabel_, gap, gap, labelWidth, wrapLabel ? labelText.cy : controlHeight);
            move(connectCombo_, comboLeft, controlTop + (controlHeight - comboHeight) / 2, comboWidth, dropdownHeight);
            move(connectButton_, comboLeft + comboWidth + gap, controlTop, buttonWidth, controlHeight);
        }
        int tabHeight = std::max(0, height - statusHeight - connectHeight);
        move(tabs_, 0, connectHeight, width, tabHeight);
        RECT display{0, 0, width, tabHeight};
        TabCtrl_AdjustRect(tabs_, FALSE, &display);
        OffsetRect(&display, 0, connectHeight);
        display.right = std::max(display.left, display.right - scrollbarWidth);
        display.bottom = std::max(display.top, display.bottom);
        // Raise the page before its scrollbar so moving the scrollbar cannot leave the page behind the tabs.
        move(page_, display.left, display.top, display.right - display.left, display.bottom - display.top, true);
        moveScrollbar(display, HWND_TOP);
        prepositionTerminal(display);
        commit();
        if (!targetSize) EnsureActiveTabVisible();
        LayoutStatusParts(width);
        LayoutChildren();
    }

    void PaintMenuSeparator()
    {
        // Cover the native one-pixel menu divider with the themed client background.
        WINDOWINFO info{sizeof(info)};
        if (!GetMenu(frame_) || !GetWindowInfo(frame_, &info)) return;
        int top = info.rcClient.top - info.rcWindow.top;
        RECT separator{info.rcClient.left - info.rcWindow.left, top - 1, info.rcClient.right - info.rcWindow.left, top};
        HDC deviceContext = GetWindowDC(frame_);
        if (!deviceContext) return;
        FillRect(deviceContext, &separator, theme::BackgroundBrush());
        ReleaseDC(frame_, deviceContext);
    }

    void EnsureActiveTabVisible()
    {
        // Let the native tab control scroll the selection into view after a resize.
        int selected = TabCtrl_GetCurSel(tabs_);
        RECT item{};
        if (selected < 0 || !TabCtrl_GetItemRect(tabs_, selected, &item) ||
            (item.left >= 0 && item.right <= theme::TabStripWidth(tabs_))) return;
        TabCtrl_SetCurSel(tabs_, -1);
        TabCtrl_SetCurSel(tabs_, selected);
    }

    void UpdateTabMetrics()
    {
        // Size controls using the Windows text font and DPI-scaled padding.
        if (!tabs_) return;
        UINT dpi = GetDpiForWindow(tabs_);
        UniqueGdiObject font = CreateMessageFont(tabs_);
        HFONT controlFont = font ? reinterpret_cast<HFONT>(font.get()) :
            reinterpret_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));
        for (HWND control : {connectLabel_, connectCombo_, connectButton_, tabs_, status_, fullscreenExit_})
            SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(controlFont), TRUE);
        controlFont_ = std::move(font);
        int textHeight = MeasureControlText(tabs_, L"Mg").cy;
        int itemHeight = textHeight + MulDiv(4, dpi, USER_DEFAULT_SCREEN_DPI);
        SendMessageW(connectCombo_, CB_SETITEMHEIGHT, 0, itemHeight);
        SendMessageW(connectCombo_, CB_SETITEMHEIGHT, static_cast<WPARAM>(-1), itemHeight);
        SendMessageW(status_, SB_SETMINHEIGHT, itemHeight, 0);

        // Bound title growth independently of the active session and scale for larger message fonts.
        tabWidth_ = std::clamp(textHeight * 12, MulDiv(200, dpi, USER_DEFAULT_SCREEN_DPI),
            MulDiv(320, dpi, USER_DEFAULT_SCREEN_DPI));
        int tabHeight = std::max(MulDiv(32, dpi, USER_DEFAULT_SCREEN_DPI),
            textHeight + MulDiv(14, dpi, USER_DEFAULT_SCREEN_DPI));
        TabCtrl_SetItemSize(tabs_, tabWidth_, tabHeight);
        for (size_t index = 0; index < sessions_.size(); ++index) UpdateTab(index);

        if (swatchDpi_ == dpi) return;
        swatchDpi_ = dpi;
        int size = MulDiv(16, dpi, USER_DEFAULT_SCREEN_DPI);
        int inset = MulDiv(2, dpi, USER_DEFAULT_SCREEN_DPI);
        for (size_t index = 0; index < std::size(TabColors); ++index)
        {
            BITMAPINFO info{};
            info.bmiHeader = {sizeof(BITMAPINFOHEADER), size, -size, 1, 32, BI_RGB};
            DWORD *pixels = nullptr;
            colorSwatches_[index].reset(CreateDIBSection(nullptr, &info, DIB_RGB_COLORS,
                reinterpret_cast<void **>(&pixels), nullptr, 0));
            if (!pixels) continue;
            std::fill_n(pixels, size * size, 0);
            COLORREF color = TabColors[index].color;
            DWORD pixel = 0xFF000000 | (GetRValue(color) << 16) | (GetGValue(color) << 8) | GetBValue(color);
            for (int y = inset; y < size - inset; ++y)
                std::fill_n(pixels + y * size + inset, size - inset * 2, pixel);
        }
    }

    void LayoutChildren()
    {
        // Hide inactive terminals before positioning the selected terminal and scrollbar.
        if (!page_) return;
        Session *active = CurrentSession();
        for (const auto &session : sessions_)
        {
            if (!session.attached || !IsSessionTerminal(session)) continue;
            if (&session != active) ShowWindowAsync(session.terminal, SW_HIDE);
        }
        if (active && active->attached && IsSessionTerminal(*active)) PositionEmbedded(*active, true);
        SyncScrollbar();
    }

    void SyncScrollbar()
    {
        if (!scrollbar_) return;

        // Place a host-owned themed scrollbar beside the clipped PuTTY terminal page.
        Session *session = CurrentSession();
        SCROLLINFO scroll{sizeof(scroll), SIF_RANGE | SIF_PAGE | SIF_POS};
        bool visible = session && session->attached && session->hasScrollbar &&
            IsSessionTerminal(*session) && IsWindowVisible(session->terminal) &&
            GetScrollInfo(session->terminal, SB_VERT, &scroll);
        // A lost capture or a different session ends tracking even if SB_ENDSCROLL never arrives.
        bool enabled = visible && IsWindowEnabled(session->terminal) && !IsHungAppWindow(session->terminal);
        if (trackingTerminal_ && (!enabled || trackingTerminal_ != session->terminal || GetCapture() != scrollbar_))
        {
            if (GetCapture() == scrollbar_) SendMessageW(scrollbar_, WM_CANCELMODE, 0, 0);
            trackingTerminal_ = nullptr;
        }
        if (!visible)
        {
            if (IsWindowVisible(scrollbar_)) ShowWindow(scrollbar_, SW_HIDE);
            return;
        }

        RECT rectangle{};
        if (!GetClientRect(page_, &rectangle))
        {
            ShowWindow(scrollbar_, SW_HIDE);
            return;
        }
        MapWindowPoints(page_, frame_, reinterpret_cast<POINT *>(&rectangle), 2);
        int scrollbarWidth = GetSystemMetricsForDpi(SM_CXVSCROLL, GetDpiForWindow(session->terminal));
        rectangle.left = rectangle.right;
        rectangle.right += scrollbarWidth;

        if (!trackingTerminal_)
        {
            SCROLLINFO current{sizeof(current), SIF_RANGE | SIF_PAGE | SIF_POS};
            bool changed = !GetScrollInfo(scrollbar_, SB_CTL, &current) || current.nMin != scroll.nMin ||
                current.nMax != scroll.nMax || current.nPage != scroll.nPage || current.nPos != scroll.nPos;
            if (changed)
            {
                scroll.fMask |= SIF_DISABLENOSCROLL;
                SetScrollInfo(scrollbar_, SB_CTL, &scroll, TRUE);
            }
        }
        if (!!IsWindowEnabled(scrollbar_) != enabled) EnableWindow(scrollbar_, enabled);
        RECT current{};
        GetWindowRect(scrollbar_, &current);
        MapWindowPoints(nullptr, frame_, reinterpret_cast<POINT *>(&current), 2);
        HWND above = GetWindow(scrollbar_, GW_HWNDPREV);
        bool positioned = EqualRect(&current, &rectangle) && IsWindowVisible(scrollbar_) &&
            (fullscreen_ ? above == fullscreenExit_ : !above);
        if (!positioned)
            SetWindowPos(scrollbar_, fullscreen_ ? fullscreenExit_ : HWND_TOP, rectangle.left, rectangle.top,
                rectangle.right - rectangle.left, rectangle.bottom - rectangle.top, SWP_NOACTIVATE | SWP_SHOWWINDOW);
    }

    void HandleScrollbar(WPARAM value)
    {
        // Forward proxy scrollbar actions to the active embedded terminal.
        UINT request = LOWORD(value);
        HWND previous = std::exchange(trackingTerminal_, nullptr);
        Session *session = CurrentSession();
        if (!session || !session->attached || !IsSessionTerminal(*session) || !IsWindowEnabled(session->terminal) ||
            IsHungAppWindow(session->terminal) || (previous && previous != session->terminal))
        {
            SyncScrollbar();
            return;
        }

        // Send the full thumb position directly. PuTTY owns and updates its native scrollbar.
        bool thumb = request == SB_THUMBTRACK || request == SB_THUMBPOSITION;
        SCROLLINFO proxy{sizeof(proxy), SIF_TRACKPOS};
        if (thumb && !GetScrollInfo(scrollbar_, SB_CTL, &proxy))
        {
            SyncScrollbar();
            return;
        }

        DWORD_PTR result = 0;
        bool sent = SendMessageTimeoutW(session->terminal, thumb ? WM_SYSCOMMAND : WM_VSCROLL,
            thumb ? PuttyScroll : request, thumb ? proxy.nTrackPos : 0, SMTO_ABORTIFHUNG | SMTO_BLOCK,
            PollInterval, &result) != 0;
        if (sent && request == SB_THUMBTRACK) trackingTerminal_ = session->terminal;
        if (!trackingTerminal_) SyncScrollbar();
        if (request == SB_ENDSCROLL) FocusCurrentSession();
    }

    void ActivateSession(size_t index, bool focus = true)
    {
        // Synchronize the selected tab, terminal visibility, captions, status, and focus.
        if (index >= sessions_.size())
        {
            search_.Update(nullptr);
            UpdateStatus();
            return;
        }

        TabCtrl_SetCurSel(tabs_, static_cast<int>(index));
        Layout();
        Session &session = sessions_[index];
        search_.Update(session.attached && IsSessionTerminal(session) ? session.terminal : nullptr);
        UpdateStatus();
        SetSessionTitle(index, sessions_[index].title);
        if (focus) FocusCurrentSession();
    }

    void FocusCurrentSession()
    {
        // Prefer active dialogs, then embedded or separate terminal windows.
        Session *session = CurrentSession();
        if (!session) return;
        ProcessWindows windows = WindowsForProcess(session->processId);
        if (windows.dialog)
        {
            ShowWindowAsync(windows.dialog, SW_RESTORE);
            SetForegroundWindow(windows.dialog);
            return;
        }
        if (IsSessionTerminal(*session) && IsHungAppWindow(session->terminal)) return;
        if (session->attached && IsSessionTerminal(*session))
        {
            if (!HostForeground()) SetForegroundWindow(frame_);
            // Let PuTTY change focus on its own thread; discard stale requests if the user moves focus meanwhile.
            PostMessageW(session->terminal, WM_SYSCOMMAND, PuttyFocus, reinterpret_cast<LPARAM>(GetFocus()));
            return;
        }
        HWND target = windows.terminal ? windows.terminal : windows.visible;
        if (target == windows.terminal && !session->attachFailed) return;
        if (target)
        {
            ShowWindowAsync(target, SW_RESTORE);
            SetForegroundWindow(target);
        }
    }

    void CycleSession(int direction)
    {
        if (sessions_.empty()) return;
        int current = TabCtrl_GetCurSel(tabs_);
        int count = static_cast<int>(sessions_.size());
        int next = (current + direction + count) % count;
        ActivateSession(static_cast<size_t>(next));
    }

    void SetDetectedTitle(size_t index, const std::wstring &title)
    {
        // Retain PuTTY's live title while respecting any host-owned tab alias.
        if (index >= sessions_.size()) return;
        Session &session = sessions_[index];
        session.detectedTitle = title.empty() ? L"PuTTY" : title;
        if (session.customTitle.empty()) SetSessionTitle(index, session.detectedTitle);
    }

    void UpdateTab(size_t index)
    {
        const Session &session = sessions_[index];
        // Keep the lock in the accessible name and reserve room for the session beside long group names.
        std::wstring label = session.locked ? L"[Locked] " : L"";
        if (session.group)
        {
            const std::wstring &group = session.group->name;
            HDC context = GetDC(tabs_);
            if (context)
            {
                HGDIOBJ old = SelectObject(context, controlFont_.get());
                int fit = 0;
                SIZE size{};
                int width = tabWidth_ / (session.locked ? 4 : 3);
                GetTextExtentExPointW(context, group.data(), static_cast<int>(group.size()),
                    width, &fit, nullptr, &size);
                if (old) SelectObject(context, old);
                ReleaseDC(tabs_, context);
                if (fit && IS_HIGH_SURROGATE(group[fit - 1])) --fit;
                label += L"[" + group.substr(0, fit) + (static_cast<size_t>(fit) < group.size() ? L"\u2026] " : L"] ");
            }
        }
        label = EscapeLabel(label + session.title);
        TCITEMW item{};
        item.mask = TCIF_TEXT | TCIF_PARAM;
        item.pszText = label.data();
        item.lParam = session.color != CLR_INVALID ? session.color :
            session.group ? session.group->color : CLR_INVALID;
        TabCtrl_SetItem(tabs_, static_cast<int>(index), &item);
        InvalidateRect(tabs_, nullptr, FALSE);
    }

    void SetSessionTitle(size_t index, const std::wstring &title)
    {
        // Keep the tab label and active host title synchronized.
        if (index >= sessions_.size()) return;
        Session &session = sessions_[index];
        session.title = title.empty() ? L"PuTTY" : title;

        UpdateTab(index);
        if (index == CurrentIndex())
        {
            std::wstring frameTitle = WindowTitle;
            frameTitle += L" - ";
            frameTitle += session.title;
            SetWindowTextW(frame_, frameTitle.c_str());
        }
    }

    void RemoveSession(size_t index)
    {
        // Remove completed tab state and select the nearest surviving session.
        if (index >= sessions_.size()) return;
        HWND focus = GetFocus();
        bool restoreFocus = HostForeground() && !IsConnectControl(focus) && !search_.Owns(focus);
        bool wasCurrent = index == CurrentIndex();
        TabCtrl_DeleteItem(tabs_, static_cast<int>(index));
        sessions_.erase(sessions_.begin() + static_cast<ptrdiff_t>(index));
        Layout();
        if (sessions_.empty())
        {
            search_.Update(nullptr);
            DeleteMenu(menu_, 1, MF_BYPOSITION);
            sessionMenu_ = nullptr;
            DrawMenuBar(frame_);
            SetWindowTextW(frame_, WindowTitle);
            UpdateStatus();
            return;
        }
        size_t next = std::min(index, sessions_.size() - 1);
        if (wasCurrent || CurrentIndex() >= sessions_.size()) ActivateSession(next, restoreFocus);
        else UpdateStatus();
    }

    static void PostClose(Session &session, HWND target)
    {
        if (IsWindowEnabled(target) && PostMessageW(target, WM_CLOSE, 0, 0))
            session.closeRequestedAt = GetTickCount64();
    }

    void RequestClose(size_t index, bool force = false)
    {
        // Route close requests to the terminal or its currently visible PuTTY dialog.
        if (index >= sessions_.size()) return;
        Session &session = sessions_[index];
        if (session.closing || (session.locked && !force)) return;
        session.closing = true;
        if (IsSessionTerminal(session)) PostClose(session, session.terminal);
        UpdateStatus();
    }

    void RequestCloseAll(bool force = false)
    {
        // Include duplicates that PuTTY started since the last poll.
        AdoptJobProcesses();
        for (size_t index = 0; index < sessions_.size(); ++index) RequestClose(index, force);
    }

    void ExitLeavingSessions()
    {
        // Detach every terminal before closing only the tab host.
        if (!DetachAll())
        {
            MessageBoxW(frame_,
                L"PuTTYTab could not detach every session. The host will remain open so the "
                L"sessions are not interrupted.", WindowTitle, MB_OK | MB_ICONERROR);
            return;
        }
        DestroyWindow(frame_);
    }

    void SetExiting(bool exiting)
    {
        // Keep host and embedded launch commands in sync until shutdown finishes or is cancelled.
        exiting_ = exiting;
        if (exiting) SetPropW(frame_, L"PuTTYTab.Exiting", frame_);
        else RemovePropW(frame_, L"PuTTYTab.Exiting");
        EnableWindow(connectCombo_, !exiting);
        EnableWindow(connectButton_, !exiting);
    }

    void BeginExit()
    {
        // Offer safe close or detach behavior for all active sessions.
        if (sessions_.empty())
        {
            DestroyWindow(frame_);
            return;
        }

        if (exiting_)
        {
            int answer = MessageBoxW(frame_,
                L"Some PuTTY sessions are still closing. Exit PuTTYTab now and "
                L"detach the remaining windows? Pending close requests may still be processed by PuTTY.",
                WindowTitle, MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2);
            if (answer == IDYES) ExitLeavingSessions();
            return;
        }
        int answer = MessageBoxW(frame_,
            L"Close all PuTTY sessions before exiting?\n\nChoose No to leave them running as separate windows.",
            WindowTitle, MB_YESNOCANCEL | MB_ICONQUESTION | MB_DEFBUTTON3);
        if (answer == IDCANCEL) return;
        if (answer == IDNO)
        {
            ExitLeavingSessions();
            return;
        }

        SetExiting(true);
        RequestCloseAll(true);
        UpdateStatus();
    }

    void ForwardToPutty(WPARAM command)
    {
        Session *session = CurrentSession();
        if (!CanUseTerminal(session)) return;
        PostMessageW(session->terminal, WM_SYSCOMMAND, command, 0);
    }

    void UpdateFullscreenExit()
    {
        // Reveal the button at the top edge without resizing the terminal or covering its scrollbar.
        RECT frame{}, button{};
        POINT point{};
        bool visible = IsWindowVisible(fullscreenExit_);
        int edge = MulDiv(3, GetDpiForWindow(frame_), USER_DEFAULT_SCREEN_DPI);
        if (HostForeground() && GetCursorPos(&point) && GetWindowRect(frame_, &frame) && PtInRect(&frame, point))
        {
            if (point.y < frame.top + edge)
            {
                if (!visible && !suppressFullscreenExit_ && !(GetAsyncKeyState(VK_LBUTTON) & 0x8000))
                    ShowWindow(fullscreenExit_, SW_SHOWNA);
                return;
            }
            if (GetWindowRect(fullscreenExit_, &button) && PtInRect(&button, point)) return;
        }
        if (visible) ShowWindow(fullscreenExit_, SW_HIDE);
        suppressFullscreenExit_ = false;
    }

    void ToggleFullscreen()
    {
        // Save and restore the standard frame around borderless fullscreen mode.
        if (!fullscreen_)
        {
            normalPlacement_.length = sizeof(normalPlacement_);
            GetWindowPlacement(frame_, &normalPlacement_);
            normalFrameStyle_ = GetWindowLongPtrW(frame_, GWL_STYLE);
            MONITORINFO monitor{sizeof(monitor)};
            GetMonitorInfoW(MonitorFromWindow(frame_, MONITOR_DEFAULTTONEAREST), &monitor);

            fullscreen_ = true;
            suppressFullscreenExit_ = false;
            SetMenu(frame_, nullptr);
            ShowConnectBar(false);
            ShowWindow(tabs_, SW_HIDE);
            ShowWindow(status_, SW_HIDE);
            SetWindowLongPtrW(frame_, GWL_STYLE, normalFrameStyle_ & ~WS_OVERLAPPEDWINDOW);
            SetWindowPos(frame_, alwaysOnTop_ ? HWND_TOPMOST : HWND_TOP, monitor.rcMonitor.left, monitor.rcMonitor.top,
                monitor.rcMonitor.right - monitor.rcMonitor.left, monitor.rcMonitor.bottom - monitor.rcMonitor.top,
                SWP_FRAMECHANGED | SWP_NOACTIVATE);
        }
        else
        {
            fullscreen_ = false;
            SetWindowLongPtrW(frame_, GWL_STYLE, normalFrameStyle_);
            SetMenu(frame_, menu_);
            ShowConnectBar(connectBarVisible_);
            ShowWindow(tabs_, SW_SHOW);
            ShowWindow(status_, statusVisible_ ? SW_SHOW : SW_HIDE);
            SetWindowPlacement(frame_, &normalPlacement_);
            SetWindowPos(frame_, alwaysOnTop_ ? HWND_TOPMOST : HWND_NOTOPMOST, 0, 0, 0, 0,
                SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
            DrawMenuBar(frame_);
        }
        Layout();
        FocusCurrentSession();
    }

    bool RefreshSavedSessions()
    {
        // Publish a new list only after the entire portable or registry store was read successfully.
        std::vector<std::wstring> sessions;
        HKEY key = nullptr;
        LSTATUS status = RegOpenKeyExW(HKEY_CURRENT_USER, SessionRegistryPath, 0, KEY_ENUMERATE_SUB_KEYS, &key);
        if (status == ERROR_SUCCESS)
        {
            std::array<wchar_t, 256> name{};
            for (DWORD index = 0;; ++index)
            {
                status = RegEnumKeyW(key, index, name.data(), static_cast<DWORD>(name.size()));
                if (status != ERROR_SUCCESS) break;
                std::wstring decoded = DecodeSessionName(name.data());
                if (_wcsicmp(decoded.c_str(), L"Default Settings") != 0) sessions.push_back(std::move(decoded));
            }
            RegCloseKey(key);
            sessionListError_ = status != ERROR_NO_MORE_ITEMS;
        }
        else sessionListError_ = status != ERROR_FILE_NOT_FOUND && status != ERROR_PATH_NOT_FOUND;
        if (sessionListError_) return false;

        // Avoid resetting the editable combo while the user is typing or opening the dropdown.
        std::ranges::sort(sessions, [](const auto &left, const auto &right)
        {
            return _wcsicmp(left.c_str(), right.c_str()) < 0;
        });
        if (sessions == savedSessions_) return true;

        // Remember a removed profile while the edit box still contains its name.
        std::wstring text = WindowText(connectCombo_);
        if (missingSession_.empty())
        {
            std::wstring value = text;
            if (const auto *saved = ResolveSavedSession(value)) missingSession_ = *saved;
        }
        savedSessions_ = std::move(sessions);
        if (!missingSession_.empty() && FindSavedSession(missingSession_)) missingSession_.clear();

        DWORD start = 0, end = 0;
        SendMessageW(connectEdit_, EM_GETSEL, reinterpret_cast<WPARAM>(&start), reinterpret_cast<LPARAM>(&end));
        ComboBox_ResetContent(connectCombo_);
        for (const auto &name : savedSessions_) ComboBox_AddString(connectCombo_, name.c_str());
        SetWindowTextW(connectCombo_, text.c_str());
        SendMessageW(connectEdit_, EM_SETSEL, start, end);
        return true;
    }

    void BuildMenu(HMENU menu, Session *session)
    {
        // Build each popup on demand and share command availability between the menu bar and tab menu.
        for (int index = GetMenuItemCount(menu) - 1; index >= 0; --index)
            DeleteMenu(menu, index, MF_BYPOSITION);
        auto action = [menu](UINT command, const wchar_t *label, bool checked = false)
        {
            AppendMenuW(menu, MF_STRING | (checked ? MF_CHECKED : 0), command, label);
        };
        auto separator = [menu]()
        {
            if (GetMenuItemCount(menu)) AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
        };

        if (menu == viewMenu_)
        {
            if (sessions_.size() > 1)
            {
                action(IDM_VIEW_NEXT, L"&Next Tab\tCtrl+Tab");
                action(IDM_VIEW_PREVIOUS, L"&Previous Tab\tCtrl+Shift+Tab");
                separator();
            }
            action(IDM_VIEW_ALWAYS_ON_TOP, L"Always on &Top", alwaysOnTop_);
            action(IDM_VIEW_FULLSCREEN, L"&Full Screen\tF11", fullscreen_);
            action(IDM_VIEW_STATUS_BAR, L"&Status Bar", statusVisible_);
            action(IDM_VIEW_CONNECT_BAR, L"&Connect Bar\tAlt+R", connectBarVisible_);
            action(IDM_VIEW_CLICKABLE_URLS, L"&Make URLs Clickable", mouseHook_ != nullptr);
            return;
        }

        bool context = menu != fileMenu_ && menu != sessionMenu_;
        bool terminal = CanUseTerminal(session);
        if ((menu == fileMenu_ || context) && !exiting_)
        {
            action(IDM_FILE_NEW, context ? L"New &Session...\tCtrl+Shift+T" : L"&New Session...\tCtrl+Shift+T");
            if (!context)
            {
                // Keep command IDs bound to the names shown, even if the Connect Bar refreshes.
                savedMenuNames_.clear();
                if (RefreshSavedSessions() && !savedSessions_.empty())
                {
                    HMENU saved = CreatePopupMenu();
                    constexpr size_t maximum = IDM_SAVED_SESSION_LAST - IDM_SAVED_SESSION_FIRST + 1;
                    size_t count = std::min(savedSessions_.size(), maximum);
                    savedMenuNames_.assign(savedSessions_.begin(), savedSessions_.begin() + count);
                    for (size_t index = 0; index < count; ++index)
                    {
                        std::wstring label = EscapeLabel(savedMenuNames_[index]);
                        AppendMenuW(saved, MF_STRING, IDM_SAVED_SESSION_FIRST + index, label.c_str());
                    }
                    if (savedSessions_.size() > maximum)
                        AppendMenuW(saved, MF_STRING | MF_GRAYED, 0, L"(Additional sessions omitted)");
                    AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(saved), L"Open &Saved Session");
                }
                action(IDM_FILE_ARGUMENTS, L"Open with &Arguments...\tCtrl+Shift+N");
            }
            if (terminal) action(IDM_FILE_DUPLICATE, L"&Duplicate Session\tCtrl+Shift+D");
        }

        if (session && (menu == sessionMenu_ || context))
        {
            if (terminal && !context)
            {
                action(IDM_SESSION_LOG, L"&Event Log");
                action(IDM_SESSION_RECONFIGURE, L"Chan&ge Settings...");
            }
            if (terminal && IsDisconnectedTerminal(*session))
                action(IDM_SESSION_RESTART, L"&Reconnect Session\tCtrl+Shift+R");

            // Tab actions are available while PuTTY is still starting.
            separator();
            action(IDM_SESSION_RENAME, L"Re&name Tab...");
            if (!session->customTitle.empty()) action(IDM_SESSION_RESET_NAME, L"Reset Tab Na&me");
            HMENU colors = CreatePopupMenu();
            BuildColorMenu(colors, false);
            AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(colors), L"Ta&b Color");
            HMENU groups = CreatePopupMenu();
            BuildGroupMenu(groups);
            AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(groups), L"Tab Gro&up");
            action(IDM_SESSION_LOCK, L"Loc&k Tab", session->locked);
            size_t index = CurrentIndex();
            if (index > 0) action(IDM_SESSION_MOVE_LEFT, L"Move Tab &Left\tCtrl+Shift+PgUp");
            if (index + 1 < sessions_.size()) action(IDM_SESSION_MOVE_RIGHT, L"Move Tab R&ight\tCtrl+Shift+PgDn");
        }

        if (menu == sessionMenu_ && session && terminal)
        {
            separator();
            action(IDM_SESSION_COPY, L"&Copy");
            action(IDM_SESSION_PASTE, L"&Paste");
            action(IDM_SESSION_COPY_ALL, L"C&opy All to Clipboard");
            if (session->attached)
            {
                action(IDM_SESSION_FIND, L"&Find...\tCtrl+Shift+F");
                action(IDM_SESSION_FIND_NEXT, L"Find Ne&xt\tCtrl+F3");
                action(IDM_SESSION_FIND_PREVIOUS, L"Find Pre&vious\tCtrl+Shift+F3");
            }
            action(IDM_SESSION_CLEAR_SCROLLBACK, L"Clear &Scrollback");
            action(IDM_SESSION_RESET, L"Rese&t Terminal");
            separator();
            action(IDM_SESSION_HELP, L"PuTTY &Help");
            action(IDM_SESSION_ABOUT, L"&About PuTTY");
        }

        if ((menu == fileMenu_ || context) && session)
        {
            bool current = !session->locked && !session->closing;
            bool others = std::ranges::any_of(sessions_, [session](const Session &candidate)
            {
                return &candidate != session && !candidate.locked && !candidate.closing;
            });
            if (current || others) separator();
            if (current) action(IDM_FILE_CLOSE, L"&Close Tab\tCtrl+Shift+W");
            if (others) action(IDM_FILE_CLOSE_OTHERS, L"Close &Other Tabs");
            if (!context && sessions_.size() > 1 && (current || others))
                action(IDM_FILE_CLOSE_ALL, L"Close A&ll Tabs");
        }
        if (menu == fileMenu_)
        {
            separator();
            action(IDM_FILE_EXIT, L"E&xit");
        }
    }

    void LayoutStatusParts(int width)
    {
        UINT dpi = GetDpiForWindow(status_);
        int padding = MulDiv(20, dpi, USER_DEFAULT_SCREEN_DPI);
        int countWidth = MeasureControlText(status_, statusText_[0]).cx + padding;

        // Keep the session state readable and show its group only when the entire name fits.
        int grip = GetSystemMetricsForDpi(SM_CXVSCROLL, dpi);
        std::wstring state = statusText_[1] + statusText_[2];
        int stateWidth = MeasureControlText(status_, state).cx + padding;
        if (!statusText_[2].empty() && countWidth + stateWidth + grip > width)
        {
            state = statusText_[1];
            stateWidth = MeasureControlText(status_, state).cx + padding;
        }

        // Give the session state the entire bar when large text leaves no room for the count.
        if (countWidth + stateWidth + grip > width)
        {
            int edge = -1;
            SendMessageW(status_, SB_SETPARTS, 1, reinterpret_cast<LPARAM>(&edge));
            SendMessageW(status_, SB_SETTEXTW, 0, reinterpret_cast<LPARAM>(state.c_str()));
            return;
        }
        countWidth = std::clamp(MulDiv(120, dpi, USER_DEFAULT_SCREEN_DPI), countWidth, width - stateWidth - grip);
        int stateRight = std::max(countWidth + stateWidth, width / 2);

        // Display only complete shortcuts, leaving space at the right for the sizing grip.
        int available = width - stateRight - padding - grip;
        std::wstring hints;
        for (const wchar_t *hint : {L"Alt+R: connect", L"   Ctrl+Shift+T: new", L"   F11: full screen"})
        {
            if (MeasureControlText(status_, hints + hint).cx > available) break;
            hints += hint;
        }
        int parts[] = {countWidth, hints.empty() ? -1 : stateRight, -1};
        SendMessageW(status_, SB_SETPARTS, hints.empty() ? 2 : 3, reinterpret_cast<LPARAM>(parts));
        SendMessageW(status_, SB_SETTEXTW, 0, reinterpret_cast<LPARAM>(statusText_[0].c_str()));
        SendMessageW(status_, SB_SETTEXTW, 1, reinterpret_cast<LPARAM>(state.c_str()));
        if (!hints.empty()) SendMessageW(status_, SB_SETTEXTW, 2, reinterpret_cast<LPARAM>(hints.c_str()));
    }

    void UpdateStatus(std::span<const ProcessWindows> detected = {})
    {
        // Summarize the session count and active PuTTY lifecycle state.
        if (!status_) return;
        std::wstring count = std::to_wstring(sessions_.size());
        count += sessions_.size() == 1 ? L" session" : L" sessions";
        std::wstring state = L"No active session";
        Session *session = CurrentSession();
        if (session)
        {
            auto found = std::ranges::find(detected, session->processId, &ProcessWindows::processId);
            ProcessWindows windows = found != detected.end() ? *found : WindowsForProcess(session->processId);
            if (session->closing && session->terminal && !IsWindowEnabled(session->terminal))
                state = L"Close confirmation open";
            else if (session->closing) state = L"Closing...";
            else if (windows.dialog) state = L"PuTTY dialog open";
            else if (session->attachFailed) state = L"Separate PuTTY window";
            else if (!session->terminal) state = L"Waiting for PuTTY...";
            else if (IsHungAppWindow(session->terminal)) state = L"PuTTY is not responding";
            else if (IsDisconnectedTerminal(*session)) state = L"Session inactive";
            else state = L"PuTTY terminal active";
            if (session->locked) state = L"Tab locked | " + state;
        }
        if (sessionListError_) state = L"Unable to refresh saved sessions";
        if (exiting_) state = L"Waiting for sessions to close...";

        std::wstring group;
        if (session && session->group && !sessionListError_ && !exiting_)
            group = L" | Group: " + session->group->name;
        std::array text{std::move(count), std::move(state), std::move(group)};
        if (text == statusText_) return;
        statusText_ = std::move(text);
        RECT client{};
        GetClientRect(status_, &client);
        LayoutStatusParts(client.right);
    }

    size_t CurrentIndex() const
    {
        int index = tabs_ ? TabCtrl_GetCurSel(tabs_) : -1;
        return index >= 0 ? static_cast<size_t>(index) : sessions_.size();
    }

    Session *CurrentSession()
    {
        size_t index = CurrentIndex();
        return index < sessions_.size() ? &sessions_[index] : nullptr;
    }

    size_t SessionIndex(DWORD processId) const
    {
        auto iterator = std::ranges::find(sessions_, processId, &Session::processId);
        return static_cast<size_t>(std::distance(sessions_.begin(), iterator));
    }

    bool HostForeground() const
    {
        HWND foreground = GetForegroundWindow();
        return foreground && (foreground == frame_ || IsChild(frame_, foreground) || search_.Owns(foreground));
    }

    bool UrlClickAvailable() const
    {
        return mouseHook_ && HostForeground() && !(GetAsyncKeyState(VK_CONTROL) & 0x8000) &&
            !(GetAsyncKeyState(VK_SHIFT) & 0x8000) && !(GetAsyncKeyState(VK_MENU) & 0x8000) &&
            !(GetAsyncKeyState(VK_LWIN) & 0x8000) && !(GetAsyncKeyState(VK_RWIN) & 0x8000) &&
            !(GetAsyncKeyState(VK_RBUTTON) & 0x8000) && !(GetAsyncKeyState(VK_MBUTTON) & 0x8000);
    }

    bool SetUrlCursor(HWND terminal)
    {
        // Show the link cursor while a plain click can open a URL.
        Session *session = CurrentSession();
        POINT point{};
        if (!UrlClickAvailable() || !session || terminal != session->terminal ||
            !session->attached || !IsSessionTerminal(*session) || (GetAsyncKeyState(VK_LBUTTON) & 0x8000) ||
            !GetCursorPos(&point) || WindowFromPoint(point) != terminal ||
            !ScreenToClient(terminal, &point) || urls::AtPoint(terminal, point).empty()) return false;
        SetCursor(LoadCursorW(nullptr, IDC_HAND));
        return true;
    }

    void UpdateUrlCursor()
    {
        // Refresh a stationary pointer after modifier, preference, or terminal changes.
        Session *session = CurrentSession();
        POINT point{};
        if (!session || !session->attached || !IsSessionTerminal(*session) || !GetCursorPos(&point) ||
            WindowFromPoint(point) != session->terminal) return;
        DWORD_PTR result = 0;
        SendMessageTimeoutW(session->terminal, WM_SETCURSOR, reinterpret_cast<WPARAM>(session->terminal),
            MAKELPARAM(HTCLIENT, WM_MOUSEMOVE), SMTO_ABORTIFHUNG | SMTO_ERRORONEXIT, 50, &result);
    }

    void OpenClickedUrls()
    {
        // A second press can turn a link click into a word or line selection.
        // Compare in the same unsigned 32-bit time domain as the mouse hook.
        while (!urlClicks_.empty() &&
            static_cast<DWORD>(GetTickCount64()) - urlClicks_.front().time > GetDoubleClickTime())
        {
            UrlClick click = std::move(urlClicks_.front());
            urlClicks_.pop_front();
            Session *session = CurrentSession();
            if (!HostForeground() || !session || session->processId != click.processId ||
                !session->attached || !IsSessionTerminal(*session)) continue;

            // Permit focus notifications to reach the host while PuTTY focuses its terminal.
            DWORD_PTR result = 0;
            if (SendMessageTimeoutW(session->terminal, WM_SYSCOMMAND, PuttyFocus,
                reinterpret_cast<LPARAM>(GetFocus()), SMTO_ABORTIFHUNG | SMTO_ERRORONEXIT, 50, &result) &&
                reinterpret_cast<INT_PTR>(ShellExecuteW(frame_, L"open", click.url.c_str(), nullptr, nullptr,
                    SW_SHOWNORMAL)) <= 32)
                MessageBoxW(frame_, L"Unable to open the URL.", WindowTitle, MB_OK | MB_ICONERROR);
        }
    }

    void HandleMouse(WPARAM message, const MSLLHOOKSTRUCT &mouse)
    {
        // Let PuTTY select text normally and open URLs only after a click without dragging.
        if (message == WM_MOUSEMOVE && pressedUrl_.empty()) return;
        if ((message != WM_LBUTTONDOWN && message != WM_LBUTTONUP && message != WM_MOUSEMOVE) ||
            !UrlClickAvailable())
        {
            pressedUrl_.clear();
            return;
        }
        Session *session = CurrentSession();
        POINT point = mouse.pt;
        if (message == WM_LBUTTONDOWN)
        {
            DWORD process = session && session->attached && IsSessionTerminal(*session) &&
                WindowFromPoint(point) == session->terminal ? session->processId : 0;
            bool multiple = process && process == lastUrlProcess_ && mouse.time - lastUrlDown_ <= GetDoubleClickTime() &&
                abs(point.x - urlClickPoint_.x) <= GetSystemMetrics(SM_CXDOUBLECLK) / 2 &&
                abs(point.y - urlClickPoint_.y) <= GetSystemMetrics(SM_CYDOUBLECLK) / 2;
            if (multiple && !urlClicks_.empty() && urlClicks_.back().time == lastUrlDown_ &&
                urlClicks_.back().processId == process)
                urlClicks_.pop_back();
            lastUrlProcess_ = process;
            lastUrlDown_ = mouse.time;
            urlClickPoint_ = mouse.pt;
            pressedUrl_.clear();
            if (!multiple && process && ScreenToClient(session->terminal, &point))
                pressedUrl_ = urls::AtPoint(session->terminal, point);
            return;
        }
        if (pressedUrl_.empty()) return;

        // Cancel the pending link as soon as the gesture becomes a drag.
        UINT dpi = GetDpiForWindow(frame_);
        if (abs(mouse.pt.x - urlClickPoint_.x) > GetSystemMetricsForDpi(SM_CXDRAG, dpi) ||
            abs(mouse.pt.y - urlClickPoint_.y) > GetSystemMetricsForDpi(SM_CYDRAG, dpi))
        {
            pressedUrl_.clear();
            return;
        }
        if (message != WM_LBUTTONUP) return;

        // Capture the clicked URL before terminal output can move another link under the pointer.
        if (session && session->processId == lastUrlProcess_ && WindowFromPoint(point) == session->terminal &&
            ScreenToClient(session->terminal, &point) && urls::AtPoint(session->terminal, point) == pressedUrl_)
            urlClicks_.push_back({lastUrlProcess_, lastUrlDown_, std::move(pressedUrl_)});
        pressedUrl_.clear();
    }

    LRESULT HandleKeyboard(int code, WPARAM message, const KBDLLHOOKSTRUCT &key)
    {
        // Translate host-wide shortcuts while keyboard focus belongs to embedded PuTTY.
        auto pass = [&]()
        {
            return CallNextHookEx(keyboardHook_, code, message, reinterpret_cast<LPARAM>(&key));
        };
        if (key.vkCode >= keys_.size()) return pass();
        if (key.vkCode == VK_LCONTROL || key.vkCode == VK_RCONTROL || key.vkCode == VK_LSHIFT ||
            key.vkCode == VK_RSHIFT || key.vkCode == VK_LMENU || key.vkCode == VK_RMENU ||
            key.vkCode == VK_LWIN || key.vkCode == VK_RWIN)
            PostMessageW(frame_, WmUpdateUrlCursor, 0, 0);

        // Preserve each key's pass-through decision across auto-repeat and key-up.
        KeyState &state = keys_[key.vkCode];
        bool down = message == WM_KEYDOWN || message == WM_SYSKEYDOWN;
        bool up = message == WM_KEYUP || message == WM_SYSKEYUP;
        if (up)
        {
            bool consumed = state == KeyState::Consumed;
            state = KeyState::Idle;
            return consumed ? 1 : pass();
        }
        if (!down) return pass();
        if (state != KeyState::Idle) return state == KeyState::Consumed ? 1 : pass();
        state = KeyState::Passed;
        if (!HostForeground()) return pass();
        if (fullscreen_ && IsWindowVisible(fullscreenExit_))
        {
            suppressFullscreenExit_ = true;
            ShowWindowAsync(fullscreenExit_, SW_HIDE);
        }

        // Map scoped modifier chords to host commands without leaking consumed keys into PuTTY.
        bool control = (GetAsyncKeyState(VK_CONTROL) & 0x8000) != 0;
        bool shift = (GetAsyncKeyState(VK_SHIFT) & 0x8000) != 0;
        bool alt = (GetAsyncKeyState(VK_MENU) & 0x8000) != 0;
        bool windowsKey = (GetAsyncKeyState(VK_LWIN) & 0x8000) != 0 || (GetAsyncKeyState(VK_RWIN) & 0x8000) != 0;
        if (windowsKey) return pass();
        bool findFocused = search_.Owns(GetForegroundWindow());
        bool menuMnemonic = !findFocused && !control && !shift && alt &&
            (key.vkCode == 'F' || key.vkCode == 'S' || key.vkCode == 'V');
        if (menuMnemonic || (!control && !shift && !alt && key.vkCode == VK_F10))
        {
            state = KeyState::Consumed;
            PostMessageW(frame_, WmMenuMnemonic, menuMnemonic ? key.vkCode : 0, 0);
            return 1;
        }
        if (!findFocused && !control && !shift && alt && key.vkCode == 'R')
        {
            state = KeyState::Consumed;
            PostMessageW(frame_, WmFocusConnectBar, 0, 0);
            return 1;
        }
        UINT command = 0;
        if (control && shift && !alt && key.vkCode == 'F') command = IDM_SESSION_FIND;
        else if (control && !alt && key.vkCode == VK_F3)
            command = shift ? IDM_SESSION_FIND_PREVIOUS : IDM_SESSION_FIND_NEXT;
        else if (control && shift && !alt && key.vkCode == 'T') command = IDM_FILE_NEW;
        else if (control && shift && !alt && key.vkCode == 'D') command = IDM_FILE_DUPLICATE;
        else if (control && shift && !alt && key.vkCode == 'N') command = IDM_FILE_ARGUMENTS;
        else if (control && shift && !alt && key.vkCode == 'R') command = IDM_SESSION_RESTART;
        else if (control && shift && !alt && key.vkCode == 'W') command = IDM_FILE_CLOSE;
        else if (control && shift && !alt && key.vkCode == VK_PRIOR) command = IDM_SESSION_MOVE_LEFT;
        else if (control && shift && !alt && key.vkCode == VK_NEXT) command = IDM_SESSION_MOVE_RIGHT;
        else if (control && !alt && key.vkCode == VK_TAB) command = shift ? IDM_VIEW_PREVIOUS : IDM_VIEW_NEXT;
        else if (control && !shift && !alt && key.vkCode == VK_PRIOR) command = IDM_VIEW_PREVIOUS;
        else if (control && !shift && !alt && key.vkCode == VK_NEXT) command = IDM_VIEW_NEXT;
        else if (control && !shift && !alt && key.vkCode == VK_F4) command = IDM_FILE_CLOSE;
        else if (!findFocused && !control && !shift && alt && key.vkCode == VK_F4) command = IDM_FILE_EXIT;
        else if ((!control && !shift && !alt && key.vkCode == VK_F11) ||
            (!control && !shift && alt && key.vkCode == VK_RETURN))
            command = IDM_VIEW_FULLSCREEN;
        if (control && !shift && !alt && key.vkCode >= '1' && key.vkCode <= '9' &&
            static_cast<size_t>(key.vkCode - '1') < sessions_.size())
        {
            state = KeyState::Consumed;
            PostMessageW(frame_, WmActivateTab, sessions_[key.vkCode - '1'].processId, 0);
            return 1;
        }

        if (!command) return pass();

        // Deliver target-sensitive commands to the session that owned the shortcut.
        state = KeyState::Consumed;
        bool targeted = command == IDM_FILE_DUPLICATE || command == IDM_FILE_CLOSE ||
            command == IDM_SESSION_RESTART || command == IDM_SESSION_MOVE_LEFT || command == IDM_SESSION_MOVE_RIGHT ||
            command == IDM_SESSION_FIND || command == IDM_SESSION_FIND_NEXT || command == IDM_SESSION_FIND_PREVIOUS;
        Session *target = targeted ? CurrentSession() : nullptr;
        if (!targeted || target) PostMessageW(frame_, WmShortcut, command, target ? target->processId : 0);
        return 1;
    }

    HINSTANCE instance_ = nullptr;
    HWND frame_ = nullptr;
    HWND connectLabel_ = nullptr;
    HWND connectCombo_ = nullptr;
    HWND connectEdit_ = nullptr;
    HWND connectList_ = nullptr;
    HWND connectButton_ = nullptr;
    HWND tabs_ = nullptr;
    HWND page_ = nullptr;
    HWND scrollbar_ = nullptr;
    HWND status_ = nullptr;
    HWND trackingTerminal_ = nullptr;
    HWND fullscreenExit_ = nullptr;
    HMENU menu_ = nullptr;
    HMENU fileMenu_ = nullptr;
    HMENU sessionMenu_ = nullptr;
    HMENU viewMenu_ = nullptr;
    DWORD menuProcess_ = 0;
    HHOOK keyboardHook_ = nullptr;
    HHOOK mouseHook_ = nullptr;
    UniqueHandle job_;
    UniqueGdiObject controlFont_;
    TerminalSearch search_;
    std::array<UniqueGdiObject, std::size(TabColors)> colorSwatches_;
    UINT swatchDpi_ = 0;
    int tabWidth_ = 0;
    std::vector<Session> sessions_;
    std::vector<std::shared_ptr<TabGroup>> groups_;
    std::vector<std::wstring> savedSessions_;
    std::vector<std::wstring> savedMenuNames_;
    std::wstring missingSession_;
    std::wstring puttyPath_;
    std::wstring tooltipText_;
    std::array<std::wstring, 3> statusText_;
    std::array<KeyState, 256> keys_{};
    WINDOWPLACEMENT normalPlacement_{sizeof(normalPlacement_)};
    POINT dragOrigin_{};
    POINT urlClickPoint_{};
    LONG_PTR normalFrameStyle_ = 0;
    DWORD clickedProcess_ = 0, draggedProcess_ = 0, middleProcess_ = 0;
    DWORD lastUrlProcess_ = 0, lastUrlDown_ = 0;
    std::wstring pressedUrl_;
    std::deque<UrlClick> urlClicks_;
    bool alwaysOnTop_ = false;
    bool fullscreen_ = false;
    bool suppressFullscreenExit_ = false;
    bool statusVisible_ = true;
    bool connectBarVisible_ = true;
    bool sessionListError_ = false;
    bool autocompletingConnectBar_ = false;
    bool completingConnectInput_ = false;
    bool draggingTab_ = false;
    bool exiting_ = false;
};

App *App::current_ = nullptr;

_Use_decl_annotations_
int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR arguments, int showCommand)
{
    App app(instance);
    if (!app.Initialise(showCommand)) return 1;
    return app.Run(arguments ? arguments : L"");
}
