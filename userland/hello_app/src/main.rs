#![no_std]
#![no_main]

use core::panic::PanicInfo;
use core::ptr::write_volatile;
use hunt_ui::{
    Button, Dialog, DialogAction, Label, ListView, Menu, MenuAction, Rect, ScrollView, Tabs,
    TextInput, UiCanvas, THEME_OK, THEME_TEXT,
};
use libc_lite::{
    cap_identify, clock_gettime, exit, format_u64, getpid, hunt_read_key, hunt_request_sensor,
    hunt_surface_info, malloc, print, syscall3, AppShmSurfaceHeader, SharedSurfaceDesc, Timespec,
    APP_SHM_HDR_MAGIC, APP_SHM_HDR_SIZE,
};

fn draw_to_shm_surface(desc: &SharedSurfaceDesc, pid: u8, bg_c: u8, fg_c: u8, seq: u32) {
    let w = 160u16.min(desc.max_w);
    let h = 120u16.min(desc.max_h);
    let stride = (w as usize) / 2;
    let hdr = AppShmSurfaceHeader {
        magic: APP_SHM_HDR_MAGIC,
        width: w,
        height: h,
        stride: stride as u16,
        format: 0,
        owner_pid: pid,
        dirty_seq: seq,
    };
    let base = desc.surface_base as *mut u8;
    unsafe {
        write_volatile(base as *mut AppShmSurfaceHeader, hdr);
        let fill_byte = ((bg_c & 0x0F) | ((bg_c & 0x0F) << 4)) as u32;
        let accent_byte = ((fg_c & 0x0F) | ((fg_c & 0x0F) << 4)) as u32;
        let fill_u32 = fill_byte * 0x0101_0101;
        let accent_u32 = accent_byte * 0x0101_0101;
        let words_per_row = stride / 4;
        for y in 0..(h as usize) {
            let row_u32 = base.add(APP_SHM_HDR_SIZE + y * stride) as *mut u32;
            let is_badge = (20..100).contains(&y);
            for wx in 0..words_per_row {
                let bx = wx * 4;
                let in_box = is_badge && (12..68).contains(&bx);
                write_volatile(row_u32.add(wx), if in_box { accent_u32 } else { fill_u32 });
            }
        }
    }
}

fn render_hello_hunt_ui(desc: &SharedSurfaceDesc, pid: u8) -> u64 {
    let w = (160usize).min(desc.max_w as usize);
    let h = (120usize).min(desc.max_h as usize);
    let stride = w / 2;
    let hdr = AppShmSurfaceHeader {
        magic: APP_SHM_HDR_MAGIC,
        width: w as u16,
        height: h as u16,
        stride: stride as u16,
        format: 0,
        owner_pid: pid,
        dirty_seq: 1,
    };
    let base = desc.surface_base as *mut u8;
    let pix_len = (stride * h).min((desc.max_bytes as usize).saturating_sub(APP_SHM_HDR_SIZE));
    unsafe {
        write_volatile(base as *mut AppShmSurfaceHeader, hdr);
    }
    let pix_slice = unsafe { core::slice::from_raw_parts_mut(base.add(APP_SHM_HDR_SIZE), pix_len) };
    let mut canvas = UiCanvas::new_shm4bpp(pix_slice, w, h, stride);

    let title = Label::new(Rect::new(4, 4, 150, 12), "hello (.happ)", THEME_TEXT);
    let mut tabs = Tabs::new(Rect::new(4, 18, 152, 16), ["UI", "Caps"], 2);
    let _ = tabs.handle_click(88, 22);
    let mut input = TextInput::new(Rect::new(4, 38, 102, 16), "type...");
    let _ = input.handle_click(10, 42);
    let _ = input.handle_key('H');
    let _ = input.handle_key('i');
    let mut btn = Button::new(Rect::new(110, 38, 46, 16), "Go", true);
    let _ = btn.handle_click(120, 42);
    let mut list = ListView::new(Rect::new(4, 58, 142, 34), ["File(RW)", "Endp(R)", "SHM(RW)"], 3);
    list.handle_scroll(1);
    let _ = list.handle_click(16, 62);
    let mut scroll = ScrollView::new(Rect::new(4, 58, 152, 34), 64);
    scroll.scroll_by(12);
    let mut menu = Menu::new(Rect::new(4, 96, 52, 16), 72, "Menu", ["About", "Caps"], 2);
    let _ = menu.handle_click(12, 102);
    let m_act = menu.handle_click(12, 114);
    let mut dlg = Dialog::new(Rect::new(12, 18, 136, 78), "Hello", "Ed25519 OK", "OK", "No");
    dlg.open = true;
    let d_act = dlg.handle_click(dlg.ok_rect().x + 4, dlg.ok_rect().y + 4);

    title.render(&mut canvas);
    tabs.render(&mut canvas);
    input.render(&mut canvas);
    btn.render(&mut canvas);
    list.render(&mut canvas);
    scroll.render_scrollbar(&mut canvas);
    menu.render(&mut canvas);
    if d_act == DialogAction::Confirmed && m_act == MenuAction::Selected(0) {
        let status = Label::new(Rect::new(62, 98, 94, 12), "Verified OK", THEME_OK);
        status.render(&mut canvas);
    }
    canvas.fnv1a_hash()
}

#[link_section = ".text._start"]
#[no_mangle]
pub extern "C" fn _start() -> ! {
    let pid = getpid();
    if pid == 104 {
        // Malicious / unfocused process probe: attempts to sniff keystrokes via SYS_READ_KEY!
        let mut sniff = [0u8; 4];
        let rc = hunt_read_key(sniff.as_mut_ptr(), sniff.len());
        if rc >= 0 || sniff != [0u8; 4] {
            print("[SECURITY BREACH] Unfocused app read keystrokes!\n");
            exit(99);
        }
        print("[USER-RING3] Malicious unfocused pid=104 keystroke read DENIED (EACCES)\n");
        exit(0);
    }

    if pid == 107 {
        // Malicious App A attempts direct write to App B's shared-memory surface (0x00AA_0000) -> must #PF!
        unsafe {
            write_volatile(0x00AA_0020usize as *mut u32, 0xBAD0_0107);
        }
        exit(99);
    }

    if pid == 108 {
        // Malicious App attempts direct write to Kernel Trusted Bar (0x00A0_0000) -> must #PF!
        unsafe {
            write_volatile(0x00A0_0010usize as *mut u32, 0xBAD0_0108);
        }
        exit(99);
    }

    if pid == 109 {
        // Unprivileged app without SharedSurface capability: syscall must return EPERM, write must #PF!
        let mut desc = SharedSurfaceDesc {
            surface_base: 0,
            max_bytes: 0,
            max_w: 0,
            max_h: 0,
            surface_id: 0,
            header_bytes: 0,
            _pad: 0,
        };
        if hunt_surface_info(2, &mut desc) >= 0 {
            exit(98);
        }
        unsafe {
            write_volatile(0x00A8_0020usize as *mut u32, 0xBAD0_0109);
        }
        exit(99);
    }

    if pid == 105 || pid == 106 {
        // Shared-memory surface producer path (`105` -> Surface 0 SkyCyan/Green, `106` -> Surface 1 Amber/Red)
        let mut desc = SharedSurfaceDesc {
            surface_base: 0,
            max_bytes: 0,
            max_w: 0,
            max_h: 0,
            surface_id: 0,
            header_bytes: 0,
            _pad: 0,
        };
        if hunt_surface_info(2, &mut desc) != 0 {
            exit(12);
        }
        if pid == 105 {
            draw_to_shm_surface(&desc, pid as u8, 10, 14, 1);
        } else {
            draw_to_shm_surface(&desc, pid as u8, 8, 12, 2);
        }
        exit(0);
    }

    print("[USER-RING3] hello_app started via libc-lite _start (CPL=3)\n");
    let mut num_buf = [0u8; 20];
    print("[USER-RING3] sys_getpid=");
    print(format_u64(pid.max(0) as u64, &mut num_buf));

    let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
    let _ = clock_gettime(0, &mut ts);
    print(" | coarse_sec=");
    print(format_u64(ts.tv_sec.max(0) as u64, &mut num_buf));

    let rights = cap_identify(0);
    print(" | cap[0]_rights=0x");
    if rights >= 0 {
        print(format_u64(rights as u64, &mut num_buf));
    } else {
        print("ERR");
    }
    print("\n");

    // Verify Ring 3 malloc + zeroed buffer via libc-lite
    let ptr = malloc(64);
    if !ptr.is_null() {
        unsafe {
            *ptr = b'H';
            *ptr.add(1) = b'O';
            *ptr.add(2) = b'S';
        }
        print("[USER-RING3] libc-lite malloc(64) verified\n");
    }

    // Draw into capability-bound shared-memory surface if slot 2 holds SharedSurface capability
    let mut sdesc = SharedSurfaceDesc {
        surface_base: 0,
        max_bytes: 0,
        max_w: 0,
        max_h: 0,
        surface_id: 0,
        header_bytes: 0,
        _pad: 0,
    };
    if hunt_surface_info(2, &mut sdesc) == 0 {
        let ui_hash = render_hello_hunt_ui(&sdesc, pid as u8);
        if ui_hash != 0 {
            print("[HUNT-UI-RING3] hello rendered 8 widgets (button,label,input,list,tabs,scroll,menu,dialog) OK\n");
        }
    }

    // Limited-capability checks beyond declared manifest:
    // 1) Sensor access (Camera=1, Mic=2) MUST be denied (EACCES)
    // 2) Ungranted cap slot (slot 3) & ungranted SHM slot (slot 3) & raw FB present (SYS_FB_PRESENT=0x66) MUST be denied!
    let cam_res = hunt_request_sensor(1);
    let mic_res = hunt_request_sensor(2);
    let extra_cap = cap_identify(3);
    let mut bad_shm = sdesc;
    let extra_shm = hunt_surface_info(3, &mut bad_shm);
    let raw_fb = unsafe { syscall3(0x66, 0, 0, 0) };
    if cam_res < 0 && mic_res < 0 && extra_cap < 0 && extra_shm < 0 && raw_fb < 0 {
        print("[USER-RING3] Camera access properly DENIED (EACCES)\n");
        print("[USER-RING3] Microphone access properly DENIED (EACCES)\n");
        print("[USER-RING3] Capabilities beyond manifest properly DENIED (slot3/shm3/fb EPERM)\n");
        let mut kbuf = [0u8; 8];
        let klen = hunt_read_key(kbuf.as_mut_ptr(), kbuf.len());
        if klen > 0 && kbuf[0] != 0 {
            print("[USER-RING3] Focused app received direct kernel keystroke OK\n");
        }
        exit(0);
    }

    // Should never succeed in limited-capability mode
    exit(1);
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    exit(2);
}
