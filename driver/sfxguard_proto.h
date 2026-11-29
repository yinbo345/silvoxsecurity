/* =============================================================================
 * SilverFox Guard - kernel <-> user-mode wire protocol (SHARED HEADER)
 *
 * Included by ALL THREE:
 *     sfxguard.c      (kernel minifilter, /kernel build)
 *     sfxstress.c     (user-mode test client)
 *     driverlink.cpp  (the service's wiring layer, ../src/)
 *
 * KEEP THIS FILE PURE ASCII AND BOM-FREE.
 *   It is compiled by two different build scripts (kernel build_driver.sh and
 *   the user-mode build).  Line endings do not matter here -- it is only ever
 *   #included, never executed as a script (that rule is for .ps1/.bat).
 *
 * Only fixed-width, trivially-marshallable types.  Both sides are MSVC on
 *   Win64 => `int` / `unsigned int` are 4 bytes on both.  No `wchar_t` in the
 *   wire structs on purpose: C and C++ disagree about wchar_t being a distinct
 *   type, so use `unsigned short` and be done with it.  No padding surprises
 *   because every member is 4 bytes except the trailing wide array, and every
 *   struct size stays a multiple of 4.
 * ========================================================================== */
#ifndef SFXGUARD_PROTO_H
#define SFXGUARD_PROTO_H

#define SFX_MSG_MAGIC      0x31465853u   /* 'SXF1' little-endian guard word */
#define SFX_PROTO_VERSION  3u            /* v1 = control only, v2 = + events/self/marker,
                                          * v3 = + network (WFP) events & counters.
                                          * [!] v3 CHANGED sizeof(SFX_EVENT) and
                                          * sizeof(SFX_MSG): kernel and user mode must
                                          * be rebuilt together.  The driver publishes
                                          * sizeof(SFX_EVENT) under
                                          * HKLM\...\Driver\EvEventSize -- check it
                                          * there if the two ever disagree. */

/* \SilverFoxGuardFltPort  --  user mode calls FilterConnectCommunicationPort */
#define SFX_PORT_NAME_W    L"\\SilverFoxGuardFltPort"
#define SFX_PORT_NAME_A    "\\SilverFoxGuardFltPort"

#define SFX_MAX_MSG_SIZE   sizeof(SFX_MSG)

/* ---- operations (SFX_MSG.Op) --------------------------------------------- */
#define SFX_OP_PING          1u   /* keep-alive from the service; resets watchdog */
#define SFX_OP_QUERY         2u   /* ask for counters */
#define SFX_OP_SET_BLOCK     3u   /* Arg1: 0 = allow-all (default), 1 = arm blocking */
#define SFX_OP_ADD_EXT       4u   /* Arg1: extension packed by SFX_PACK_EXT() */
#define SFX_OP_ADD_PID       5u   /* Arg1: pid whose writes are denied */
#define SFX_OP_ALLOW_PID     6u   /* Arg1: pid that is NEVER denied (self-protect) */
#define SFX_OP_SET_WATCHDOG  7u   /* Arg1: seconds; 0 = disabled */
#define SFX_OP_CLEAR         8u   /* wipe every rule AND disarm blocking */
#define SFX_OP_SET_POLICY    9u   /* Arg1: SFX_POL_* bitmask */
/* ---- v2 additions -------------------------------------------------------- */
#define SFX_OP_HANDSHAKE    10u   /* Arg1 = low 32 bits of the port marker,
                                   * Arg2 = high 32 bits.  See PORT MARKER below. */
#define SFX_OP_SET_SELF     11u   /* Arg1 = pid of the *service* process (the one
                                   *        self-protection protects);
                                   * Arg2 = 0 -> turn self-protection off. */
#define SFX_OP_SET_EVMASK   12u   /* Arg1 = SFX_EVMSK_* bits; 0 = data plane off */
#define SFX_OP_QUERY_STATS  13u   /* reply buffer carries an SFX_STATS struct
                                   *        (NOT an SFX_MSG) when large enough. */
#define SFX_OP_POP_EVENT    14u   /* bring-up tool: pops ONE event out of the
                                   *        kernel ring into SFX_MSG.Event*.
                                   *        Production path is FltSendMessage push. */
#define SFX_OP_SET_SELFMARK 15u   /* test client only: tells the driver what marker
                                   *        it should expect (bring-up convenience;
                                   *        never used by the service). */
/* ---- v3 additions: network (WFP) ----------------------------------------- */
#define SFX_OP_SET_WFP     16u   /* Arg1 = SFX_WFP_* bitmask; 0 = observation only.
                                   *        [!] Same safety ladder as every other
                                   *        capability: not armed => the callout still
                                   *        classifies, but ALWAYS permits. */
#define SFX_OP_ADD_BADIP   17u   /* Arg1 = IPv4 in NETWORK byte order.  A connect
                                   *        to this address is denied when the BLOCK
                                   *        bit is armed. */
#define SFX_OP_ADD_BADPORT 18u   /* Arg1 = TCP/UDP port in HOST order. */
#define SFX_OP_CLEAR_WFP   19u   /* wipe the WFP rule tables AND disarm WFP */

/* ---- WFP arming bits (SFX_OP_SET_WFP Arg1) ------------------------------- */
#define SFX_WFP_COLLECT    0x00000001u  /* emit SFX_EV_NET_CONN for outbound connects */
#define SFX_WFP_BLOCK      0x00000002u  /* deny connects that hit the bad-ip/-port table */
#define SFX_WFP_MASK_ALL   0x00000003u

/* ---- reply status (SFX_MSG.Status) --------------------------------------- */
#define SFX_OK               0
#define SFX_ERR_BADMAGIC   (-1)
#define SFX_ERR_OP         (-2)
#define SFX_ERR_ARG        (-3)
#define SFX_ERR_FULL       (-4)   /* rule table full */
#define SFX_ERR_NOCLIENT   (-5)   /* not connected */
#define SFX_ERR_AUTH       (-6)   /* handshake missing or marker mismatch */
#define SFX_ERR_EMPTY      (-7)   /* ring empty (SFX_OP_POP_EVENT) */
#define SFX_ERR_NODATA     (-8)   /* data plane not available (no ring / no mask) */

/* ---- rule-table limits --------------------------------------------------
 * These live in the SHARED header on purpose: user mode has to know when the
 * driver will answer SFX_ERR_FULL, and the test client needs to be able to
 * overflow the table deliberately.  A limit that only one side knows is a bug
 * waiting to be discovered in the field. */
#ifndef SFX_MAX_PIDS
#define SFX_MAX_PIDS  64
#endif
#ifndef SFX_MAX_EXTS
#define SFX_MAX_EXTS  32
#endif

/* ---- policy bits (SFX_OP_SET_POLICY) -------------------------------------- */
#define SFX_POL_BLOCK_CREATE     0x00000001u  /* arm blocking on IRP_MJ_CREATE      */
#define SFX_POL_BLOCK_SETINFO    0x00000002u  /* arm blocking on delete/rename      */
#define SFX_POL_PROTECT_SYS      0x00000004u  /* NEVER touch \Windows\ etc. (SAFE)  */
/* ---- v2 additions (all OFF by default -- see the safety ladder below) ---- */
#define SFX_POL_PROTECT_KILL     0x00000008u  /* self-protect also strips PROCESS_TERMINATE
                                              * OPT-IN on purpose: with it on, a hung
                                              * service can no longer be killed even by
                                              * the SCM, so it is a deliberate choice. */
#define SFX_POL_BLOCK_PROC       0x00000010u  /* arm the process-creation veto        */
#define SFX_POL_REQUIRE_MARKER   0x00000020u  /* refuse clients that did not handshake*/
#define SFX_POL_EVENTS           0x00000040u  /* push events to the service           */
#define SFX_POL_MASK_V2          0x00000078u  /* all of the above                     */

/* Default policy: both block sites armed, system dirs protected.
 * PROTECT_SYS is ON by default on purpose -- blocking inside \Windows\ is how
 * an antivirus minifilter bricks a machine.  Turning it off is the main
 * protection's explicit, deliberate choice, not something it gets by accident.
 * [!] Every v2 capability is OFF by default: a driver that is loaded but not
 *   armed must behave EXACTLY like the pure-observation skeleton.  That is the
 *   whole safety ladder -- no client, no arming, no rules. */
#define SFX_POL_DEFAULT (SFX_POL_BLOCK_CREATE | SFX_POL_BLOCK_SETINFO | SFX_POL_PROTECT_SYS)

#define SFX_EXT_LEN  3   /* we only key on up to 3 chars, e.g. "qtn", "scr"  */

/* Pack an extension into a ULONG: lowercase, ASCII, max 3 chars, NUL-padded.
 * "QTN" -> 'q' | 't'<<8 | 'n'<<16                                   */
#define SFX_PACK_EXT(c0, c1, c2)          \
    ((unsigned int)((c0) & 0xFFu)        |\
     ((unsigned int)((c1) & 0xFFu) << 8) |\
     ((unsigned int)((c2) & 0xFFu) << 16))

/* Sanity: PATH_W is in WCHARs, the buffer is 2 bytes each.  If this ever
 * changes, the two sides must change together -- which is exactly why the
 * constant lives in the shared header. */
#define SFX_EV_PATH_W   260      /* image path, in WCHARs                      */
#define SFX_EV_CMD_W    256      /* command line, in WCHARs (truncated if longer) */
#define SFX_EV_RING     128      /* slots; kernel allocates cap * sizeof(SFX_EVENT) */

/* ---- event types (SFX_EVENT.Type) ---------------------------------------- */
#define SFX_EV_NONE       0u
#define SFX_EV_PROC_CRT   1u   /* a process is being created  (veto-able point) */
#define SFX_EV_PROC_EXT   2u   /* a process is exiting                          */
#define SFX_EV_IMAGE      3u   /* an image (exe/dll/driver) is being mapped     */
#define SFX_EV_THREAD     4u   /* a thread is being created / exiting           */
#define SFX_EV_NET_CONN   5u   /* ★ v3: an outbound connection is being AUTHORISED.
                                *   WFP ALE_AUTH_CONNECT layer -- this fires BEFORE
                                *   any packet leaves, so it is a true veto point.
                                *   RemoteIp/RemotePort/RemoteProto carry the peer;
                                *   Pid is the connecting process.                  */

/* ---- event flags (SFX_EVENT.Flags) --------------------------------------- */
#define SFX_EVF_KERNEL_IMAGE 0x0001u  /* image mapped into kernel space (a driver) */
#define SFX_EVF_CROSS_THREAD 0x0002u  /* thread created by a process that is NOT
                                       * its owner => remote thread creation.
                                       * [!] This is a *candidate* signal, not a
                                       * verdict: some legitimate subsystems do
                                       * it.  Verify with the recorded pids. */
#define SFX_EVF_BLOCKED      0x0004u  /* we vetoed this operation                  */
#define SFX_EVF_EXIT         0x0008u  /* teardown notification                     */
#define SFX_EVF_IMAGE_BY_NAME 0x0010u /* we only had the (possibly truncated) name */
#define SFX_EVF_CMD_TRUNC     0x0020u /* the command line was longer than Cmd[] and
                                       * was cut.  [!] Marking it matters: the
                                       * behaviour engine matches substrings, and a
                                       * silently cut line would look like a
                                       * complete one that simply does not match. */
#define SFX_EVF_NET_V6        0x0040u /* ★ v3: the connect was to an IPv6 address.
                                       *   RemoteIp then carries the LOW 32 bits of
                                       *   the address, which is exact only for
                                       *   IPv4-mapped (::ffff:a.b.c.d) peers.  For a
                                       *   native v6 peer the port/proto/pid stay
                                       *   correct and the address does NOT -- hence
                                       *   this flag exists instead of pretending. */

/* ---- the event record ----------------------------------------------------
 * Fixed size, POD, 4-byte aligned.  Header is 11 ULONGs = 44 bytes, then two
 * wide arrays.  44 + 520 + 512 = 1076, a multiple of 4 => no trailing padding,
 * and the kernel and the service agree on the layout by construction.
 *
 * [!!] Why the command line is in here at all: the service's behaviour engine
 *    (behavior.cpp) judges the NORMALISED COMMAND LINE.  Until now it only got
 *    that from the user-mode ETW channel, i.e. after the fact and only if that
 *    channel was alive (and ETW here has a history of dying in ways that need
 *    a reboot).  The process-creation callback hands us the same string
 *    SYNCHRONOUSLY, before the process runs.  That is the single most valuable
 *    byte payload this driver can carry, so it is carried. */
typedef struct _SFX_EVENT {
    unsigned int  Type;       /* SFX_EV_*                                        */
    unsigned int  Flags;      /* SFX_EVF_*                                       */
    unsigned int  Pid;        /* subject process (owner, for image/thread)       */
    unsigned int  Ppid;       /* parent pid (PROC_CRT) / creating pid (THREAD)   */
    unsigned int  Tid;        /* thread id (THREAD events), else 0               */
    unsigned int  TickMs;     /* monotonic ms since boot (NEVER wall clock: the
                               * kernel code in this project is only allowed to
                               * use monotonic time -- see the iron rules)      */
    unsigned int  Seq;        /* monotonic sequence; a GAP means events were
                               * dropped, and EvDropped says how many          */
    unsigned int  PathChars;  /* valid WCHARs in Path, excluding the NUL         */
    unsigned int  CmdChars;   /* valid WCHARs in Cmd, excluding the NUL          */
    unsigned int  Status;     /* NTSTATUS of the operation, when meaningful      */
    unsigned int  Pad;        /* keeps the wide arrays 4-byte aligned            */
    /* ---- v3: network peer (SFX_EV_NET_CONN).  4-byte members on purpose so the
     * wide arrays below stay 4-byte aligned with no padding. ---- */
    unsigned int  RemoteIp;   /* peer IPv4, NETWORK byte order (see SFX_EVF_NET_V6) */
    unsigned int  RemotePort; /* peer port, HOST order                            */
    unsigned int  RemoteProto;/* 6 = TCP, 17 = UDP (0 when the layer did not say) */
    unsigned short Path[SFX_EV_PATH_W];   /* DOS-style image path (if known)    */
    unsigned short Cmd[SFX_EV_CMD_W];     /* command line (PROC_CRT only)       */
} SFX_EVENT;

/* ---- full statistics (reply to SFX_OP_QUERY_STATS) -----------------------
 * [!] Why a second struct instead of more Reserved[] slots: SFX_MSG has to stay
 *   size-stable for the existing commands, and squeezing ~20 counters into 4
 *   leftover slots would rebuild the very problem this project keeps hitting
 *   ("the thing that is not exposed cannot be diagnosed").  Additive is safe:
 *   an old client sends QUERY_STATS to a new driver and just gets a longer
 *   reply; a new client sending it to an old driver gets SFX_ERR_OP. */
typedef struct _SFX_STATS {
    unsigned int Size;          /* == sizeof(SFX_STATS); lets the receiver sanity check */
    unsigned int ProtoVer;

    /* registration results: 0 = OK, otherwise the NTSTATUS the kernel returned.
     * [!] Exposed because "the callback failed to register" and "the callback
     *   never fired" look identical from the outside -- and both look like
     *   "protection is on".  Never let a registration failure be silent. */
    int          StProcCb;
    int          StImageCb;
    int          StThreadCb;
    int          StObCb;
    int          StPortCb;

    unsigned int CbInFlight;    /* callbacks running RIGHT NOW (0 => safe to unload) */
    unsigned int SelfPid;       /* process the self-protection guards (0 = off)      */
    unsigned int HandshakeOk;   /* 1 = the connected client proved it knows the marker */
    unsigned int NoHandshake;   /* connections that never handshook                  */
    unsigned int BadHandshake;  /* handshakes with a wrong marker                    */
    unsigned int EvMask;        /* SFX_EVMSK_* currently armed                       */
    unsigned int EvRingCap;     /* 0 => data plane unavailable                       */
    unsigned int EvQueued;      /* enqueued by callbacks                             */
    unsigned int EvDropped;     /* [!] ring full => dropped.  MUST be visible: a silent
                                 *   drop turns "protection working" into a lie.     */
    unsigned int EvSent;        /* handed to FltSendMessage successfully             */
    unsigned int EvSendFail;    /* FltSendMessage refused (no client / queue full)   */
    unsigned int ProcSeen;      /* process-create callbacks                          */
    unsigned int ProcExit;      /* process-exit callbacks                            */
    unsigned int ProcBlocked;   /* process creations we vetoed                       */
    unsigned int ImageSeen;     /* image-load callbacks                              */
    unsigned int ImageKernel;   /* of which kernel-mode images (drivers)             */
    unsigned int ThreadSeen;    /* thread-create callbacks                           */
    unsigned int ThreadCross;   /* of which creator != owner (remote-thread candidate)*/
    unsigned int ObStripped;    /* handles we trimmed (injection bits)               */
    unsigned int ObKillStripped;/* handles we trimmed of PROCESS_TERMINATE           */
    unsigned int OpNoHandshake; /* ops refused because no handshake (policy)         */
    unsigned int LegacyClient;  /* ops accepted from a client that did not handshake  */

    /* ---- v3: kernel WFP (the network event source) -------------------------
     * [!] Same rule as the four callbacks above: "registration failed" and
     *   "registration never happened" are indistinguishable from the outside,
     *   and BOTH look like "network protection is on".  So every step of the
     *   WFP bring-up gets its own NTSTATUS slot.  A driver that cannot open a
     *   WFP engine must say so, not go quiet. */
    int          StWfpDevice;   /* IoCreateDevice (callout needs a device object) */
    int          StWfpCallout;  /* FwpsCalloutRegister0                           */
    int          StWfpEngine;   /* FwpmEngineOpen0                                */
    int          StWfpSubLayer; /* FwpmSubLayerAdd0                               */
    int          StWfpFilter;   /* FwpmFilterAdd0 (v4; v6 shares this verdict)     */
    unsigned int WfpArmed;      /* SFX_WFP_* currently armed                      */
    unsigned int WfpCalloutId;  /* 0 => not registered                            */
    unsigned int WfpSeen;       /* connects classified                            */
    unsigned int WfpBlocked;    /* connects we denied                             */
    unsigned int WfpDropped;    /* [!] events lost because the ring was full      */
    unsigned int WfpBadIp;      /* entries in the bad-ip table                    */
    unsigned int WfpBadPort;    /* entries in the bad-port table                  */
    unsigned int Reserved[2];
} SFX_STATS;

/* ---- event mask (SFX_OP_SET_EVMASK) ------------------------------------- */
#define SFX_EVMSK_PROC    0x00000001u
#define SFX_EVMSK_IMAGE   0x00000002u
#define SFX_EVMSK_THREAD  0x00000004u
#define SFX_EVMSK_EXITS   0x00000008u  /* process/thread exit notifications */
#define SFX_EVMSK_DEFAULT (SFX_EVMSK_PROC | SFX_EVMSK_IMAGE | SFX_EVMSK_THREAD)

/* ---- PORT MARKER --------------------------------------------------------
 * The driver invents a 64-bit marker at every load and publishes it under
 * HKLM\SOFTWARE\SilverFoxGuard\Driver\PortMarker (REG_QWORD).  A client that
 * wants to be trusted must present it via SFX_OP_HANDSHAKE.
 *
 * [!] Honest scope: this stops a *blind* admin-level process from connecting and
 *   sending CLEAR (disarming everything).  It does NOT stop an attacker who can
 *   read HKLM -- that already implies SYSTEM/admin.  What it buys is that the
 *   port is no longer a "connect and take over" surface, and that the service
 *   learns its own pid for self-protection in the same step.
 *   The real lock on the port stays the security descriptor (SYSTEM/admin only)
 *   plus MaxConnections=1.
 * [!] Enforcement is a policy bit (SFX_POL_REQUIRE_MARKER), default OFF, so a
 *   bring-up client can still talk to the driver.  The counter LegacyClient
 *   makes "somebody is talking without a handshake" visible either way. */
#define SFX_REG_MARKER_NAME L"PortMarker"

/* ---- rule-table / message layout (unchanged v1) -------------------------- */
typedef struct _SFX_MSG {
    unsigned int  Magic;      /* must equal SFX_MSG_MAGIC            */
    unsigned int  Op;         /* SFX_OP_*                            */
    unsigned int  Flags;      /* op-specific, usually 0              */
    unsigned int  Arg1;       /* op-specific                         */
    unsigned int  Arg2;       /* op-specific                         */

    /* ---- reply (driver -> caller), filled in by the driver ---- */
    int           Status;     /* SFX_OK / SFX_ERR_*                  */
    unsigned int  Value1;     /* QUERY: CreateSeen                   */
    unsigned int  Value2;     /* QUERY: Blocked                      */
    unsigned int  Value3;     /* QUERY: BlockEnabled | ClientConnected<<1 | WatchdogTrips<<8 */
    unsigned int  Value4;     /* QUERY: rule counts: pids | exts<<8  */
    unsigned int  Reserved[6];/* Reserved[0] = SetInfoSeen (IRP_MJ_SET_INFORMATION pre-op calls)
                               * Reserved[1] = AllowedWrite (rule hit but rescued by allow-pid)
                               * Reserved[2] = ProcSeen     (v2 process-create callbacks)
                               * Reserved[3] = ImageSeen    (v2 image-load callbacks)
                               * Reserved[4] = EvQueued     (v2 enqueued events)
                               * Reserved[5] = EvDropped    (v2 dropped events -- must be 0) */

    /* ---- bring-up only: SFX_OP_POP_EVENT fills these from an SFX_EVENT ---- */
    unsigned int  EventType;  /* SFX_EV_*                            */
    unsigned int  EventFlags; /* SFX_EVF_*                           */
    unsigned int  EventPid;
    unsigned int  EventPpid;
    unsigned int  EventTickMs;
    unsigned int  EventRemoteIp;    /* v3: SFX_EV_NET_CONN only */
    unsigned int  EventRemotePort;
    unsigned int  EventRemoteProto;
    unsigned int  EventPathChars;   /* 0 = no path; the text follows Path[] */
    unsigned short Path[SFX_EV_PATH_W];
} SFX_MSG;

/* Decode helpers for Value3 / Value4 / Reserved (kept here so both sides agree) */
#define SFX_R0_SETINFO(m)   ((m)->Reserved[0])
#define SFX_R1_ALLOWED(m)   ((m)->Reserved[1])
#define SFX_R2_PROCCB(m)    ((m)->Reserved[2])
#define SFX_R3_IMGCB(m)     ((m)->Reserved[3])
#define SFX_R4_EVQUEUED(m)  ((m)->Reserved[4])
#define SFX_R5_EVDROPPED(m) ((m)->Reserved[5])
#define SFX_V3_ENABLED(v)   ((v) & 0x1u)
#define SFX_V3_CLIENT(v)    (((v) >> 1) & 0x1u)
#define SFX_V3_TRIPS(v)     (((v) >> 8) & 0xFFu)
#define SFX_V3_MODE(v)      SFX_V3_ENABLED(v)
#define SFX_V4_PIDS(v)      ((v) & 0xFFu)
#define SFX_V4_EXTS(v)      (((v) >> 8) & 0xFFu)

#endif /* SFXGUARD_PROTO_H */
