# VDK Roadmap: Full Windows Compatibility on macOS

## Текущее состояние

VDK запускает x86_64 Windows PE-файлы нативно на macOS Apple Silicon через Rosetta 2. API-вызовы перехватываются через thunk/trampoline и обрабатываются в Rust.

### Что работает сейчас

| Приложение | Статус |
|-----------|--------|
| Консольные утилиты (hello.exe) | Полностью работает |
| Tetris (консольная игра) | Полностью работает |
| 7-Zip installer | Установка работает, GUI диалог отображается |
| 7z.exe (консоль) | Работает, C++ exceptions обрабатываются |
| GZDoom | Доходит до main loop, окно открывается |
| GUI приложения (pe32plus_gui.exe) | Окно, GDI рисование, message loop |

### Текущая статистика

- **~315 Windows API** зарегистрированы в dispatch
- **~260 API** реально реализованы
- **~56 API** — заглушки (return 0)
- **12 системных DLL** загружаются из sysroot
- **Однопоточная** модель выполнения

---

## Фаза 0: Стабилизация ядра (1-2 месяца)

Фундамент, без которого невозможно двигаться дальше.

### 0.1 Многопоточность

Сейчас VDK однопоточный. Почти все серьёзные приложения (Office, драйверы, игры) требуют потоков.

- [ ] Реальный CreateThread с pthread_create
- [ ] Потокобезопасный SavedState (per-thread)
- [ ] Потокобезопасные WinState, HandleTable, HeapAlloc
- [ ] Per-thread TEB (каждый поток получает свой TEB)
- [ ] Per-thread thunk page (или thread-local thunk dispatch)
- [ ] CriticalSection → pthread_mutex
- [ ] SRWLock → pthread_rwlock
- [ ] ConditionVariable → pthread_cond
- [ ] WaitForMultipleObjects с реальным ожиданием
- [ ] Thread Local Storage (TlsAlloc/TlsGetValue) per-thread

### 0.2 Вызов DllMain

Реальные DLL не инициализируются (DllMain пропускается). Многие API не работают без этого.

- [ ] Минимальная инициализация ntdll (LDR structures, loader lock)
- [ ] Вызов DllMain(DLL_PROCESS_ATTACH) для безопасных DLL
- [ ] Обработка зависимостей инициализации (порядок вызова)
- [ ] DllMain(DLL_THREAD_ATTACH) при создании потоков
- [ ] CRT initialization (_DllMainCRTStartup)

### 0.3 Полная поддержка SEH/C++ Exceptions

- [ ] RtlUnwindEx — полная реализация раскрутки стека
- [ ] __C_specific_handler — SEH фильтры и __except блоки
- [ ] __CxxFrameHandler4 — полный парсинг compressed FuncInfo
- [ ] Вложенные исключения (exception inside exception handler)
- [ ] Unwind через trampoline-фреймы (PE → Rust → PE)
- [ ] Vectored Exception Handling (AddVectoredExceptionHandler)

### 0.4 Расширенное управление памятью

- [ ] CreateFileMapping / MapViewOfFile (shared memory)
- [ ] VirtualAlloc с MEM_RESERVE + последующим MEM_COMMIT
- [ ] VirtualQuery (query memory regions)
- [ ] Section objects (NtCreateSection)
- [ ] Memory-mapped files (реальный mmap на host файлы)
- [ ] Heap: HeapCreate для множества heap'ов

---

## Фаза 1: COM/OLE Подсистема (2-3 месяца)

**Критично для Microsoft Office.** Весь Office построен на COM.

### 1.1 Базовый COM Runtime

- [ ] CoInitialize / CoInitializeEx (apartment model)
- [ ] CoCreateInstance — создание COM объектов
- [ ] IUnknown (QueryInterface, AddRef, Release)
- [ ] IClassFactory — фабрика объектов
- [ ] CoGetClassObject — поиск зарегистрированных объектов
- [ ] Реестр COM: HKCR\CLSID → DLL path → загрузка DLL → DllGetClassObject
- [ ] InprocServer32 загрузка (LoadLibrary → DllGetClassObject)
- [ ] COM Apartments (STA/MTA): message pumping для STA

### 1.2 OLE / Automation

- [ ] IDispatch (GetTypeInfo, GetIDsOfNames, Invoke)
- [ ] VARIANT / BSTR / SAFEARRAY типы данных
- [ ] OLE Automation marshaling
- [ ] Type Library loading (.tlb)
- [ ] IErrorInfo для COM ошибок
- [ ] OLE Drag & Drop (IDropSource, IDropTarget)

### 1.3 OLE Storage

- [ ] IStorage / IStream (Structured Storage)
- [ ] Чтение/запись .doc, .xls, .ppt файлов (compound documents)
- [ ] StgCreateDocfile / StgOpenStorage
- [ ] Property sets (IPropertySetStorage)

### 1.4 OLE Embedding / Linking

- [ ] IOleObject / IOleClientSite
- [ ] OLE containers (вставка объектов в документы)
- [ ] Clipboard с OLE форматами (CF_ENHMETAFILE, CF_EMBEDDEDOBJECT)

---

## Фаза 2: Полная графическая подсистема (2-3 месяца)

Сейчас GDI — минимальный: 8x8 шрифт, примитивы в framebuffer. Office и любые GUI-приложения требуют полноценной графики.

### 2.1 GDI — полная реализация

- [ ] Шрифты: TrueType/OpenType рендеринг (через FreeType или Core Text)
- [ ] GetTextMetrics, GetTextExtentPoint32 — реальные метрики
- [ ] CreateFont с параметрами (family, size, weight, italic)
- [ ] DrawText с DT_CALCRECT, DT_WORDBREAK, DT_CENTER
- [ ] CreateCompatibleDC / CreateDIBSection — offscreen rendering
- [ ] Bitmap operations: StretchBlt, TransparentBlt, AlphaBlend
- [ ] Clipping regions (CreateRectRgn, SelectClipRgn)
- [ ] Paths (BeginPath, EndPath, StrokePath, FillPath)
- [ ] Метафайлы (CreateEnhMetaFile, PlayEnhMetaFile)
- [ ] Градиенты (GradientFill)
- [ ] Printing (StartDoc, StartPage, EndPage, EndDoc → PDF генерация)

### 2.2 User32 — полная реализация

- [ ] CreateWindowEx со всеми стилями (WS_OVERLAPPED, WS_CHILD, etc.)
- [ ] Child windows / MDI (Multiple Document Interface)
- [ ] Меню: CreateMenu, CreatePopupMenu, TrackPopupMenu
- [ ] Toolbar, StatusBar, ListView, TreeView (Common Controls)
- [ ] Clipboard: OpenClipboard, GetClipboardData, SetClipboardData
- [ ] Drag & Drop: DragAcceptFiles, RegisterDragDrop
- [ ] Keyboard: GetKeyState, GetAsyncKeyState, MapVirtualKey
- [ ] Mouse: SetCapture, ReleaseCapture, TrackMouseEvent
- [ ] Timer: SetTimer, KillTimer
- [ ] MessageBox с правильными иконками и кнопками
- [ ] ScrollBar, комбобоксы, листбоксы
- [ ] Accelerators (LoadAccelerators, TranslateAccelerator)
- [ ] MDI (CreateMDIWindow, DefMDIChildProc)

### 2.3 Common Controls (comctl32)

- [ ] InitCommonControlsEx
- [ ] ListView (LVM_* messages)
- [ ] TreeView (TVM_* messages)
- [ ] Tab Control
- [ ] Toolbar / Rebar
- [ ] Status Bar
- [ ] Rich Edit Control (riched20.dll)
- [ ] Progress Bar, Trackbar, Spinner
- [ ] Date/Time Picker
- [ ] PropertySheet / PropertyPage
- [ ] ImageList (ImageList_Create, etc.)

### 2.4 Rendering Backend

Варианты:
- **Metal** (macOS native) — высокая производительность
- **Core Graphics** (Quartz) — хорошая интеграция с macOS
- **Skia** (кросс-платформенный) — используется Chrome/Flutter

Рекомендация: **Core Graphics** для 2D (GDI), **Metal** для Direct3D/OpenGL.

---

## Фаза 3: Файловая система и I/O (1-2 месяца)

### 3.1 Расширенный файловый I/O

- [ ] Асинхронный I/O: ReadFileEx, WriteFileEx, OVERLAPPED
- [ ] I/O Completion Ports (CreateIoCompletionPort, GetQueuedCompletionStatus)
- [ ] File locking (LockFile, UnlockFile)
- [ ] Sparse files
- [ ] FindFirstChangeNotification / ReadDirectoryChangesW
- [ ] File attributes: compressed, encrypted, reparse points
- [ ] Alternate Data Streams (NTFS ADS)
- [ ] File ID / index (GetFileInformationByHandle)
- [ ] Symbolic links / junctions → macOS symlinks

### 3.2 Pipe и I/O устройства

- [ ] Anonymous pipes (CreatePipe)
- [ ] Named pipes (CreateNamedPipe, ConnectNamedPipe)
- [ ] Mailslots
- [ ] Device I/O: `\\.\COM1`, `\\.\PhysicalDrive0` → macOS устройства
- [ ] DeviceIoControl для стандартных IOCTL кодов
- [ ] Console device handle (CONIN$, CONOUT$)

### 3.3 Process Creation

- [ ] CreateProcess(A/W) — запуск дочерних PE через VDK
- [ ] Наследование handles
- [ ] Redirected stdin/stdout/stderr (pipes)
- [ ] Переменные окружения дочернего процесса
- [ ] GetExitCodeProcess / WaitForSingleObject на процессе
- [ ] ShellExecute / ShellExecuteEx

---

## Фаза 4: Сеть (2-3 месяца)

### 4.1 Winsock2

- [ ] WSAStartup / WSACleanup
- [ ] socket / bind / listen / accept / connect
- [ ] send / recv / sendto / recvfrom
- [ ] select / WSAPoll
- [ ] WSAAsyncSelect (window message notification)
- [ ] WSAEventSelect (event-based)
- [ ] Overlapped I/O для сокетов
- [ ] getaddrinfo / getnameinfo
- [ ] setsockopt / getsockopt
- [ ] Трансляция: Winsock → BSD sockets (macOS POSIX)

### 4.2 WinHTTP / WinInet

- [ ] WinHttpOpen, WinHttpConnect, WinHttpOpenRequest
- [ ] InternetOpen, InternetConnect, HttpOpenRequest
- [ ] HTTPS / TLS (через macOS Security framework)
- [ ] Proxy support (WinHttpGetProxyForUrl)
- [ ] Cookie management
- [ ] FTP support (InternetConnect с INTERNET_SERVICE_FTP)
- [ ] Трансляция: WinHTTP → libcurl или NSURLSession

### 4.3 Named Pipes over Network

- [ ] NetBIOS / SMB стиль pipe sharing
- [ ] RPC over named pipes

---

## Фаза 5: Безопасность и криптография (1-2 месяца)

### 5.1 CryptoAPI

- [ ] CryptAcquireContext / CryptReleaseContext
- [ ] CryptGenRandom → arc4random/SecRandomCopyBytes
- [ ] CryptCreateHash / CryptHashData / CryptGetHashParam
- [ ] CryptEncrypt / CryptDecrypt (AES, RSA, etc.)
- [ ] CryptImportKey / CryptExportKey
- [ ] Трансляция: CryptoAPI → macOS Security.framework / CommonCrypto

### 5.2 Certificate Store

- [ ] CertOpenStore / CertCloseStore
- [ ] CertEnumCertificatesInStore
- [ ] CertGetCertificateChain
- [ ] CertVerifyCertificateChainPolicy
- [ ] Трансляция: Windows cert store → macOS Keychain

### 5.3 DPAPI

- [ ] CryptProtectData / CryptUnprotectData
- [ ] Трансляция: → macOS Keychain Services

### 5.4 SSPI / Negotiate

- [ ] AcquireCredentialsHandle
- [ ] InitializeSecurityContext
- [ ] Kerberos / NTLM (для network auth)

---

## Фаза 6: Windows Driver Framework (3-6 месяцев)

**Самая сложная часть.** Windows драйверы работают в kernel mode, VDK — userspace.

### 6.1 Архитектура

Варианты:
1. **Kernel-mode эмуляция**: Перехват ntoskrnl API, эмуляция IRQL, DPC, ISR
2. **Proxy-driver**: macOS kext/dext ↔ Windows driver через VDK
3. **Userspace WDF**: UMDF-стиль, без реального kernel access

Рекомендация: **UMDF-подход** — эмулировать WDF (Windows Driver Framework) usermode часть.

### 6.2 Минимальный Kernel

- [ ] DriverEntry вызов при загрузке .sys файла
- [ ] IoCreateDevice / IoDeleteDevice
- [ ] IRP (I/O Request Packet) dispatch
- [ ] IRQL эмуляция (PASSIVE_LEVEL, APC_LEVEL, DISPATCH_LEVEL)
- [ ] ExAllocatePool / ExFreePool → malloc/free
- [ ] KeInitializeEvent / KeSetEvent / KeWaitForSingleObject
- [ ] IoCompleteRequest
- [ ] Timer/DPC (KeInitializeDpc, KeInitializeTimer)

### 6.3 USB Drivers

- [ ] URB (USB Request Block) обработка
- [ ] USB pipe read/write → macOS IOKit USB
- [ ] USB device enumeration → IOServiceGetMatchingServices
- [ ] HID driver support → macOS IOHIDManager
- [ ] Трансляция: Windows USB stack → macOS IOKit

### 6.4 Network Drivers (NDIS)

- [ ] NdisMRegisterMiniportDriver
- [ ] NDIS OID requests
- [ ] Packet send/receive → macOS Network Extension
- [ ] Трансляция: NDIS → macOS network stack (tun/tap)

### 6.5 Display Drivers

- [ ] WDDM (Windows Display Driver Model) минимальный
- [ ] DxgkDdi* entry points
- [ ] Трансляция: WDDM → Metal/IOKit display

### 6.6 Storage Drivers

- [ ] StorPort model
- [ ] SCSI miniport
- [ ] Трансляция: → macOS IOKit storage

---

## Фаза 7: Microsoft Office (3-6 месяцев)

**Требует: Фазы 0-5 + частично Фазу 6.**

### 7.1 Минимальные требования для Office

- [ ] COM/OLE полностью (Фаза 1)
- [ ] GDI/User32 полностью (Фаза 2)
- [ ] Rich Edit Control (для Word)
- [ ] Structured Storage (для .doc/.xls/.ppt)
- [ ] MAPI stub (для Outlook интеграции)
- [ ] MSI installer support (msiexec)
- [ ] .NET Framework stub (для надстроек)

### 7.2 Word

- [ ] Rich Text rendering
- [ ] OLE document embedding
- [ ] Print → PDF
- [ ] Spell checker API → macOS NSSpellChecker
- [ ] Font enumeration → Core Text
- [ ] Page layout / pagination

### 7.3 Excel

- [ ] Spreadsheet grid control
- [ ] Formula calculation engine (внутренний)
- [ ] Chart rendering (OLE → GDI)
- [ ] VBA scripting engine (COM-based)
- [ ] ODBC для внешних данных (Фаза 1.3)

### 7.4 PowerPoint

- [ ] Slide rendering (GDI/GDI+)
- [ ] Animation engine
- [ ] OLE embedding
- [ ] Video/audio playback → AVFoundation

### 7.5 Общие компоненты Office

- [ ] MSO.dll (Office shared library)
- [ ] VBE7.dll (VBA engine)
- [ ] RICHED20.dll (Rich Edit)
- [ ] Office Click-to-Run loading
- [ ] Licensing / activation stub
- [ ] Office file format parsers (OOXML → уже в файлах)

---

## Фаза 8: DirectX и мультимедиа (3-4 месяца)

### 8.1 Direct3D 11

- [ ] ID3D11Device / ID3D11DeviceContext
- [ ] Vertex/Index/Constant buffers
- [ ] Shader compilation (HLSL → SPIR-V → Metal)
- [ ] Render targets, depth stencil
- [ ] Texture loading (DDS, PNG)
- [ ] Трансляция: D3D11 → Metal (аналогично DXVK/MoltenVK)

### 8.2 DXGI

- [ ] IDXGIFactory / IDXGIAdapter / IDXGISwapChain
- [ ] Present / ResizeBuffers
- [ ] Fullscreen → macOS fullscreen

### 8.3 DirectSound / XAudio2

- [ ] IDirectSound8 / IDirectSoundBuffer8
- [ ] XAudio2: IXAudio2 / IXAudio2SourceVoice
- [ ] Трансляция: → macOS AudioToolbox / AVAudioEngine

### 8.4 DirectInput / XInput

- [ ] Gamepad / joystick input
- [ ] Трансляция: → macOS Game Controller framework

### 8.5 Media Foundation

- [ ] IMFSourceReader (video/audio decode)
- [ ] IMFSinkWriter (encode)
- [ ] Трансляция: → macOS AVFoundation

---

## Фаза 9: .NET и CLR (3-6 месяцев)

Многие современные Windows приложения используют .NET.

### 9.1 CLR Hosting

- [ ] mscoree.dll (CLR host)
- [ ] ICLRRuntimeHost
- [ ] Assembly loading (.dll/.exe managed)
- [ ] JIT compilation (→ или использовать Mono/CoreCLR на macOS)

### 9.2 Стратегия

Варианты:
1. **Запускать .NET Core** нативно на macOS + bridge к VDK для P/Invoke
2. **Эмулировать CLR** — огромный объём работы
3. **Использовать Mono** как runtime

Рекомендация: **.NET Core/Mono bridge** — .NET код через CoreCLR, нативные DLL через VDK.

---

## Фаза 10: Полнота и совместимость (ongoing)

### 10.1 Расширение API Coverage

- [ ] Автоматический API fuzzer: запускать EXE, логировать неизвестные API, генерировать stubs
- [ ] API compatibility test suite (WinAPI conformance tests)
- [ ] Регрессионное тестирование при каждом изменении
- [ ] Wine test suite адаптация

### 10.2 Производительность

- [ ] JIT-оптимизация thunk dispatch (hot path inlining)
- [ ] Кэширование path translation
- [ ] Ленивая загрузка DLL
- [ ] Профилирование и оптимизация bottleneck'ов

### 10.3 Совместимость

- [ ] AppCompat shims (как в Windows)
- [ ] Per-app настройки (manifest файлы)
- [ ] API version negotiation (GetVersion spoofing)
- [ ] WoW64 (32-bit support через дополнительный слой)

---

## Приоритеты

```
Критичность для Office:
  ████████████████████  COM/OLE (Фаза 1)
  ████████████████████  GDI/User32 (Фаза 2)
  ██████████████████    Многопоточность (Фаза 0)
  ████████████████      Файлы/I/O (Фаза 3)
  ██████████████        Безопасность (Фаза 5)
  ████████████          Сеть (Фаза 4)
  ██████████            .NET (Фаза 9)

Критичность для драйверов:
  ████████████████████  Kernel эмуляция (Фаза 6)
  ██████████████████    Многопоточность (Фаза 0)
  ████████████████      Device I/O (Фаза 3)
  ██████████████        USB/HID (Фаза 6.3)

Критичность для игр:
  ████████████████████  DirectX (Фаза 8)
  ██████████████████    Многопоточность (Фаза 0)
  ████████████████      Аудио (Фаза 8.3)
  ██████████████        Input (Фаза 8.4)
```

## Оценка трудозатрат

| Фаза | Объём работы | Сложность |
|------|-------------|-----------|
| 0. Стабилизация ядра | 1-2 месяца | Высокая |
| 1. COM/OLE | 2-3 месяца | Очень высокая |
| 2. Графика | 2-3 месяца | Высокая |
| 3. Файлы/I/O | 1-2 месяца | Средняя |
| 4. Сеть | 2-3 месяца | Средняя |
| 5. Безопасность | 1-2 месяца | Средняя |
| 6. Драйверы | 3-6 месяцев | Экстремальная |
| 7. Office | 3-6 месяцев | Очень высокая |
| 8. DirectX | 3-4 месяца | Очень высокая |
| 9. .NET | 3-6 месяцев | Очень высокая |
| 10. Полнота | Непрерывно | - |

**Итого до запуска Office: ~12-18 месяцев** (Фазы 0-5 + 7)
**Итого до драйверов: ~8-12 месяцев** (Фазы 0, 3, 6)
**Итого до полной совместимости: ~24-36 месяцев**

---

## Ключевой принцип

> **Максимально использовать реальные Windows DLL.** Не переписывать то, что уже есть в ntdll/kernel32/user32. Rust-обработчики — только для API, которые требуют взаимодействия с macOS (графика, файлы, сеть, устройства). Всё остальное — пусть работает нативный Windows код через Rosetta 2.
