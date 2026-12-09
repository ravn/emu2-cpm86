#define _GNU_SOURCE

#include "cpm86.h"
#include "dbg.h"
#include "dos.h"
#include "dosnames.h"
#include "emu.h"
#include "env.h"
#include "keyb.h"
#include "timer.h"
#include "video.h"
#include "os.h"

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

int opt_fullscreen = 0;

uint8_t read_port(unsigned port)
{
    if(port == 0x3DA) // CGA status register
    {
        static int retrace = 0;
        retrace++;
        // Trace: TED's write_screen polls this before every char it draws to
        // video RAM, so a burst of these after a keystroke means its redraw ran.
        debug(debug_int, "\tport 3DA read (CGA retrace poll)\n");
        return (retrace >> 1) & 0x09;
    }
    else if(port == 0x3D4 || port == 0x3D5)
        return video_crtc_read(port);
    else if(port >= 0x40 && port <= 0x43)
        return port_timer_read(port);
    else if(port >= 0x60 && port <= 0x65)
        return keyb_read_port(port);
    debug(debug_port, "port read %04x\n", port);
    return 0xFF;
}

void write_port(unsigned port, uint8_t value)
{
    if(port >= 0x40 && port <= 0x43)
        port_timer_write(port, value);
    else if(port == 0x03D4 || port == 0x03D5)
        video_crtc_write(port, value);
    else if(port >= 0x60 && port <= 0x65)
        keyb_write_port(port, value);
    else
        debug(debug_port, "port write %04x <- %02x\n", port, value);
}

void emulator_update(void)
{
    debug(debug_int, "emu update cycle\n");
    cpuTriggerIRQ(0);
    update_timer();
    check_screen();
    update_keyb();
    fflush(stdout);
}

// BIOS - GET EQUIPMENT FLAG
static void intr11(void)
{
    cpuSetAX(0x0021);
}

// BIOS - GET MEMORY
static void intr12(void)
{
    cpuSetAX(640);
}

// Network access, ignored.
static void intr2a(void) {}

// Absolute disk read
static void intr25(void)
{
    debug(debug_int, "D-25%04X: CX=%04X\n", cpuGetAX(), cpuGetCX());
    // AH=80 : timeout
    // AL=02 : drive not ready
    cpuSetAX(0x8002);
    cpuSetFlag(cpuFlag_CF);

    // This call returns via RETF instead of IRET, we simulate this by
    // manipulating stack directly.
    // POP IP / CS / FLAGS
    int ip = cpuPopWord();
    int cs = cpuPopWord();
    int flags = cpuPopWord();
    // PUSH flags twice
    cpuPushWord(flags);
    cpuPushWord(flags);
    cpuPushWord(cs);
    cpuPushWord(ip);
}

// System Reset
NORETURN static void intr19(void)
{
    debug(debug_int, "INT 19: System reset!\n");
    exit(0);
}

// DOS/BIOS interface
void bios_routine(unsigned inum)
{
    if(inum == 0x21)
        intr21();
    else if(inum == 0x20)
        intr20();
    else if(inum == 0x22)
        intr22();
    else if(inum == 0x1A)
        intr1A();
    else if(inum == 0x19)
        intr19();
    else if(inum == 0x16)
        intr16();
    else if(inum == 0x10)
        intr10();
    else if(inum == 0x11)
        intr11();
    else if(inum == 0x12)
        intr12();
    else if(inum == 0x06)
    {
        uint16_t ip = cpuGetStack(0);
        uint16_t cs = cpuGetStack(2);
        print_error("error, unimplemented opcode %02X at cs:ip = %04X:%04X\n",
                    memory[cpuGetAddress(cs, ip)], cs, ip);
    }
    else if(inum == 0x00)
    {
        uint16_t ip = cpuGetStack(0);
        uint16_t cs = cpuGetStack(2);
        print_error("error, divide overflow at cs:ip = %04X:%04X\n",
                    cs, ip);
    }
    else if(inum == 0x28)
    {
        if(cpm86_active)
            intr_cpm_int28(); // CP/M-86 keyboard-poll interface
        else
            intr28();
    }
    else if(inum == 0x25)
        intr25();
    else if(inum == 0x29)
        intr29();
    else if(inum == 0x2A)
        intr2a();
    else if(inum == 0x2f)
        intr2f();
    else if(inum == 0xE0 || inum == 0xE1) // CP/M-86 BDOS entry
        intr_cpm_bdos();
    else if(inum == 0x8)
        ; // Timer interrupt - nothing to do
    else if(inum == 0x9)
        keyb_handle_irq(); // Keyboard interrupt
    else
        debug(debug_int, "UNHANDLED INT %02x, AX=%04x\n", inum, cpuGetAX());
}

static int load_binary_prog(const char *name, int bin_load_addr)
{
    FILE *f = fopen(name, "rb");
    if(!f)
        print_error("can't open '%s': %s\n", name, strerror(errno));
    unsigned n = fread(memory + bin_load_addr, 1, 0x100000 - bin_load_addr, f);
    fclose(f);
    debug(debug_int, "load binary of %02x bytes\n", n);
    return 0;
}

// Checks memory at exit: used for unit testings.
static uint8_t *chk_mem_arr = 0;
static unsigned chk_mem_len = 0;
static void check_exit_mem(void)
{
    if(!chk_mem_len || !chk_mem_arr)
        return;

    for(unsigned i = 0; i < chk_mem_len; i++)
    {
        if(chk_mem_arr[i] != memory[i])
        {
            fprintf(stderr, "%s: check memory: differ at byte %X, %02X != %02X\n",
                    prog_name, i, chk_mem_arr[i], memory[i]);
            break;
        }
    }
}

volatile int exit_cpu;
static void timer_alarm(int x)
{
    exit_cpu = 1;
}

NORETURN static void exit_handler(int x)
{
    exit(1);
}

static void init_bios_mem(void)
{
    // Reset INT 0 Vector
    put16(0x0, 0x0000);       // IP = 0000
    put16(0x2, 0x0000);       // CS = 0000
    // Hardware IRQ vectors (IRQ 0..7 -> INT 8..15):
    // Point INT 8 (Timer) and INT 9 (Keyboard) to CS=0000, IP=inum so hardware
    // IRQs enter emu2's BIOS dispatch in next_instruction().
    for(int i = 8; i <= 15; i++)
    {
        put16(i * 4, i);      // IP = inum
        put16(i * 4 + 2, 0);  // CS = 0000
    }

    // Keyboard buffer pointers in BDA (0040:001A..003E)
    memory[0x41A] = 0x1E; // buffer head offset
    memory[0x41B] = 0x00;
    memory[0x41C] = 0x1E; // buffer tail offset
    memory[0x41D] = 0x00;
    memory[0x480] = 0x1E; // buffer start offset
    memory[0x481] = 0x00;
    memory[0x482] = 0x3E; // buffer end offset
    memory[0x483] = 0x00;

    // Some of those are also in video.c, we write a
    // default value here for programs that don't call
    // INT10 functions before reading.
    memory[0x413] = 0x80; // ram size: 640k
    memory[0x414] = 0x02; //
    // Store an "INT-19h" instruction in address FFFF:0000
    memory[0xFFFF0] = 0xCB;
    memory[0xFFFF1] = 0x19;
    // BIOS date at F000:FFF5
    memory[0xFFFF5] = 0x30;
    memory[0xFFFF6] = 0x31;
    memory[0xFFFF7] = 0x2F;
    memory[0xFFFF8] = 0x30;
    memory[0xFFFF9] = 0x31;
    memory[0xFFFFA] = 0x2F;
    memory[0xFFFFB] = 0x31;
    memory[0xFFFFC] = 0x37;

    update_timer();
}

// Write the full 1 MB guest RAM flat image to the file named by EMU2_RAMDUMP.
// Also write a short sidecar <path>.cpu containing final register state so
// post-mortem can locate the exact instruction the guest was last executing.
static void dump_ram_on_exit(void)
{
    const char *path = getenv("EMU2_RAMDUMP");
    if(!path)
        return;
    FILE *f = fopen(path, "wb");
    if(f)
    {
        fwrite(memory, 1, 0x100000, f);
        fclose(f);
    }
    char cpupath[1024];
    snprintf(cpupath, sizeof(cpupath), "%s.cpu", path);
    FILE *c = fopen(cpupath, "w");
    if(c)
    {
        fprintf(c, "AX=%04X BX=%04X CX=%04X DX=%04X\n",
                cpuGetAX(), cpuGetBX(), cpuGetCX(), cpuGetDX());
        fprintf(c, "SP=%04X BP=%04X SI=%04X DI=%04X\n",
                cpuGetSP(), cpuGetBP(), cpuGetSI(), cpuGetDI());
        fprintf(c, "CS=%04X IP=%04X SS=%04X DS=%04X ES=%04X\n",
                cpuGetCS(), cpuGetIP(), cpuGetSS(), cpuGetDS(), cpuGetES());
        fclose(c);
    }
}

// ---------------------------------------------------------------------------
// ELF core dump (EMU2_COREDUMP=<path>)
//
// Writes a standard ELF32 core file with one PT_LOAD covering the full 1 MB
// guest address space and a PT_NOTE containing an NT_PRSTATUS register block
// in Linux i386 layout.  Opened by gdb, objdump, readelf, radare2, Ghidra,
// pyelftools — see docs/DEBUGGING.md for the cookbook.
//
// 8086 real-mode registers are stored in the low 16 bits of the i386 32-bit
// fields; segment selectors (cs/ds/ss/es/fs/gs) go directly to their
// matching i386 fields.  GDB's "set architecture i8086" reads segment:offset
// from cs:eip.  eflags gets a safe default (reserved bit 1 set) because
// emu2's public cpuGet API doesn't expose the full flags word.
// ---------------------------------------------------------------------------

/* Linux i386 elf_prstatus; layout is ABI, mirror the kernel's struct exactly. */
struct emu2_elf_siginfo { int32_t si_signo, si_code, si_errno; };
struct emu2_elf_timeval { int32_t tv_sec, tv_usec; };
struct emu2_user_regs_i386 {
    uint32_t ebx, ecx, edx, esi, edi, ebp, eax;
    uint32_t ds, es, fs, gs;
    uint32_t orig_eax;
    uint32_t eip;
    uint32_t cs;
    uint32_t eflags;
    uint32_t esp;
    uint32_t ss;
};
struct emu2_prstatus_i386 {
    struct emu2_elf_siginfo pr_info;
    int16_t pr_cursig;
    uint16_t pr_pad0;
    uint32_t pr_sigpend, pr_sighold;
    int32_t pr_pid, pr_ppid, pr_pgrp, pr_sid;
    struct emu2_elf_timeval pr_utime, pr_stime, pr_cutime, pr_cstime;
    struct emu2_user_regs_i386 pr_reg;
    int32_t pr_fpvalid;
};

static void dump_core_on_exit(void)
{
    const char *path = getenv("EMU2_COREDUMP");
    if(!path)
        return;
    FILE *f = fopen(path, "wb");
    if(!f)
        return;

    /* ---- build NT_PRSTATUS note ---- */
    struct emu2_prstatus_i386 prs;
    memset(&prs, 0, sizeof(prs));
    prs.pr_pid = (int32_t)getpid();
    prs.pr_reg.eax = cpuGetAX();
    prs.pr_reg.ebx = cpuGetBX();
    prs.pr_reg.ecx = cpuGetCX();
    prs.pr_reg.edx = cpuGetDX();
    prs.pr_reg.esi = cpuGetSI();
    prs.pr_reg.edi = cpuGetDI();
    prs.pr_reg.ebp = cpuGetBP();
    prs.pr_reg.esp = cpuGetSP();
    prs.pr_reg.eip = cpuGetIP();
    prs.pr_reg.cs  = cpuGetCS();
    prs.pr_reg.ds  = cpuGetDS();
    prs.pr_reg.es  = cpuGetES();
    prs.pr_reg.ss  = cpuGetSS();
    prs.pr_reg.fs  = 0;
    prs.pr_reg.gs  = 0;
    prs.pr_reg.eflags = 0x00000202; /* reserved bit 1 + IF; emu2 API hides full flags */

    const char note_name[] = "CORE"; /* 5 bytes incl NUL, padded to 8 */
    uint32_t note_namesz = sizeof(note_name); /* 5 */
    uint32_t note_descsz = sizeof(prs);
    uint32_t note_type   = 1; /* NT_PRSTATUS */
    /* Note layout: namesz(4) descsz(4) type(4) name(pad to 4) desc(pad to 4) */
    uint32_t note_total = 12 + ((note_namesz + 3) & ~3u) + ((note_descsz + 3) & ~3u);

    /* ---- ELF32 header ---- */
    uint8_t ehdr[52] = {0};
    ehdr[0]=0x7f; ehdr[1]='E'; ehdr[2]='L'; ehdr[3]='F';
    ehdr[4]=1;    /* EI_CLASS = ELFCLASS32 */
    ehdr[5]=1;    /* EI_DATA  = ELFDATA2LSB */
    ehdr[6]=1;    /* EI_VERSION = EV_CURRENT */
    /* e_type = ET_CORE (4) */        ehdr[16]=4;
    /* e_machine = EM_386 (3) */      ehdr[18]=3;
    /* e_version = 1 */               ehdr[20]=1;
    /* e_phoff = 52 */                ehdr[28]=52;
    /* e_ehsize = 52 */               ehdr[40]=52;
    /* e_phentsize = 32 */            ehdr[42]=32;
    /* e_phnum = 2 (NOTE + LOAD) */   ehdr[44]=2;

    /* ---- program headers ---- */
    uint32_t phoff = 52;
    uint32_t note_off = phoff + 2 * 32;
    uint32_t load_off = note_off + note_total;
    uint32_t mem_size = 0x100000;

    uint8_t phdr_note[32] = {0};
    phdr_note[0]=4; /* PT_NOTE */
    /* p_offset */ phdr_note[4]  = note_off      & 0xFF;
                   phdr_note[5]  = (note_off>>8) & 0xFF;
                   phdr_note[6]  = (note_off>>16)& 0xFF;
                   phdr_note[7]  = (note_off>>24)& 0xFF;
    /* p_filesz */ phdr_note[16] = note_total      & 0xFF;
                   phdr_note[17] = (note_total>>8) & 0xFF;
                   phdr_note[18] = (note_total>>16)& 0xFF;
                   phdr_note[19] = (note_total>>24)& 0xFF;

    uint8_t phdr_load[32] = {0};
    phdr_load[0]=1; /* PT_LOAD */
    /* p_offset */ phdr_load[4]  = load_off      & 0xFF;
                   phdr_load[5]  = (load_off>>8) & 0xFF;
                   phdr_load[6]  = (load_off>>16)& 0xFF;
                   phdr_load[7]  = (load_off>>24)& 0xFF;
    /* p_vaddr = 0, p_paddr = 0 */
    /* p_filesz = p_memsz = 1 MB */
    phdr_load[16] = mem_size       & 0xFF;
    phdr_load[17] = (mem_size>>8)  & 0xFF;
    phdr_load[18] = (mem_size>>16) & 0xFF;
    phdr_load[19] = (mem_size>>24) & 0xFF;
    phdr_load[20] = phdr_load[16];
    phdr_load[21] = phdr_load[17];
    phdr_load[22] = phdr_load[18];
    phdr_load[23] = phdr_load[19];
    /* p_flags = PF_R|PF_W|PF_X (7) */ phdr_load[24]=7;
    /* p_align = 1 */                  phdr_load[28]=1;

    fwrite(ehdr, 1, sizeof(ehdr), f);
    fwrite(phdr_note, 1, sizeof(phdr_note), f);
    fwrite(phdr_load, 1, sizeof(phdr_load), f);

    /* NT_PRSTATUS note */
    fwrite(&note_namesz, 4, 1, f);
    fwrite(&note_descsz, 4, 1, f);
    fwrite(&note_type,   4, 1, f);
    fwrite(note_name, 1, note_namesz, f);
    uint8_t pad[4] = {0};
    size_t namepad = ((note_namesz + 3) & ~3u) - note_namesz;
    if(namepad) fwrite(pad, 1, namepad, f);
    fwrite(&prs, 1, note_descsz, f);
    size_t descpad = ((note_descsz + 3) & ~3u) - note_descsz;
    if(descpad) fwrite(pad, 1, descpad, f);

    /* PT_LOAD contents: full 1 MB flat guest memory */
    fwrite(memory, 1, mem_size, f);
    fclose(f);
}

static void dump_mem_ranges(void)
{
    const char *dd = getenv("EMU2_DUMPMEM");
    if(!dd)
        return;
    char buf[512];
    strncpy(buf, dd, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = 0;
    char *tok = strtok(buf, ",");
    while(tok)
    {
        unsigned lo, cnt;
        char fname[128];
        if(sscanf(tok, "%x-%x-%127s", &lo, &cnt, fname) == 3)
        {
            FILE *o = fopen(fname, "wb");
            if(o)
            {
                fwrite(memory + (lo & 0xFFFFF), 1, cnt, o);
                fclose(o);
            }
        }
        tok = strtok(NULL, ",");
    }
}

int main(int argc, char **argv)
{
    int i;
    int arg_script_delay = -1;
    int arg_script_initial_delay = -1;
    int arg_script_newline_delay = -1;
    prog_name = argv[0];

    if(getenv(ENV_FULLSCREEN))
        opt_fullscreen = atoi(getenv(ENV_FULLSCREEN));

    // Process command line options
    int bin_load_seg = 0, bin_load_ip = 0, bin_load_addr = -1;
    int opt_cpu_level = 0;
    int skip_init_bios = 0;
    for(i = 1; i < argc; i++)
    {
        char flag;
        const char *opt = 0;
        char *ep;
        // Process options only *before* main program argument
        if(argv[i][0] != '-')
            break;
        flag = argv[i][1];
        // Check arguments:
        switch(flag)
        {
        case 'b':
        case 'c':
        case 'r':
        case 'm':
        case 'P':
        case 'X':
        case 's':
        case 'i':
        case 'd':
        case 'l':
            if(argv[i][2])
                opt = argv[i] + 2;
            else
            {
                if(i >= argc - 1)
                    print_usage_error("option '-%c' needs an argument.", flag);
                i++;
                opt = argv[i];
            }
        }
        // Process options
        switch(flag)
        {
        case 'h':
            print_usage();
        case 'v':
            print_version();
            exit(EXIT_SUCCESS);
        case 'f':
            opt_fullscreen = 1;
            break;
        case 'c':
            opt_cpu_level = cpuParseLevel(opt);
            if(!opt_cpu_level)
                print_usage_error("invalid CPU type '%s' "
                                  "(use 8088/8086, 80186, or 80286).",
                                  opt);
            break;
        case 'b':
            bin_load_addr = strtol(opt, &ep, 0);
            if(*ep || bin_load_addr < 0 || bin_load_addr > 0xFFFF0)
                print_usage_error("binary load address '%s' invalid.", opt);
            bin_load_ip = bin_load_addr & 0x000FF;
            bin_load_seg = (bin_load_addr & 0xFFF00) >> 4;
            break;
        case 'r':
            bin_load_seg = strtol(opt, &ep, 0);
            if((*ep != 0 && *ep != ':') || bin_load_seg < 0 || bin_load_seg > 0xFFFF)
                print_usage_error("binary run segment '%s' invalid.", opt);
            if(*ep == 0)
            {
                bin_load_ip = bin_load_seg & 0x000F;
                bin_load_seg = bin_load_seg >> 4;
            }
            else
            {
                bin_load_ip = strtol(ep + 1, &ep, 0);
                if(*ep != 0 || bin_load_ip < 0 || bin_load_ip > 0xFFFF)
                    print_usage_error("binary run address '%s' invalid.", opt);
            }
            break;
        case 's':
            {
                if (arg_script_initial_delay >= 0)
                    keyb_set_script_initial_delay(arg_script_initial_delay);

                int delay = (arg_script_delay >= 0) ? arg_script_delay : 1;

                if (arg_script_newline_delay >= 0)
                    keyb_set_script_newline_delay(arg_script_newline_delay);

                keyb_load_script(opt, delay);
            }
        break;
        case 'i':
            {
                char *ep;
                long ms = strtol(opt, &ep, 10);

                if (*ep != 0 || ms < 0 || ms > 1000000)
                    print_usage_error("initial delay '%s' invalid.", opt);

                arg_script_initial_delay = (int)ms;
            }
        break;
        case 'd':
            {
                char *ep;
                long ms = strtol(opt, &ep, 10);

                if (*ep != 0 || ms < 0 || ms > 1000000)
                    print_usage_error("keystroke delay '%s' invalid.", opt);

                arg_script_delay = (int)ms;
            }
        break;
        case 'l':
            {
                char *ep;
                long ms = strtol(opt, &ep, 10);

                if (*ep != 0 || ms < 0 || ms > 1000000)
                    print_usage_error("newline delay '%s' invalid.", opt);

                if(arg_script_delay >= 0 && ms < arg_script_delay)
                    print_usage_error("newline delay '%ld' must be >= keystroke delay '%d'.",
                                      ms, arg_script_delay);

                arg_script_newline_delay = (int)ms;
            }
        break;
        case 'm':
        {
            long v = strtol(opt, &ep, 0);
            if(*ep || v <= 0 || v > 0xFFFF)
                print_usage_error("CP/M-86 TPA size '%s' invalid.", opt);
            cpm86_tpa_kb_cli = (unsigned)v;
        }
        break;
        case 'P':
        {
            long v = strtol(opt, &ep, 0);
            if(*ep || v < 0 || v > 0xFF)
                print_usage_error("CP/M-86 poison byte '%s' invalid (0..255).", opt);
            cpm86_poison_cli = (int)v;
        }
        break;
        case 'D':
            cpm86_dirty_cli = 1;
            break;
        case 'X':
        {
            FILE *cf = fopen(opt, "rb");
            if(!cf)
                print_error("can't open '%s': %s\n", opt, strerror(errno));
            else
            {
                chk_mem_arr = malloc(1024 * 1024);
                chk_mem_len = fread(chk_mem_arr, 1, 1024 * 1024, cf);
                fprintf(stderr, "%s: will check %X bytes.\n", argv[0], chk_mem_len);
                skip_init_bios = 1;
                atexit(check_exit_mem);
            }
        }
        break;
        default:
            print_usage_error("invalid option '-%c'.", flag);
        }
    }

    // Move remaining options
    int j = 1;
    for(; i < argc; i++, j++)
        argv[j] = argv[i];
    argc = j;

    if(argc < 2)
        print_usage_error("program name expected.");

    // Init debug facilities
    init_debug(argv[1]);
    init_cpu();

    /* -c overrides EMU2_CPU, including an invalid environment setting. */
    if(!opt_cpu_level && getenv(ENV_CPU))
    {
        const char *name = getenv(ENV_CPU);
        opt_cpu_level = cpuParseLevel(name);
        if(!opt_cpu_level)
            print_error("invalid CPU type '%s' "
                        "(use 8088/8086, 80186, or 80286)\n",
                        name);
    }
    if(opt_cpu_level)
        cpuSetLevel(opt_cpu_level);

    if(getenv("EMU2_RAMDUMP"))
        atexit(dump_ram_on_exit);
    if(getenv("EMU2_COREDUMP"))
        atexit(dump_core_on_exit);

    if(bin_load_addr >= 0)
    {
        load_binary_prog(argv[1], bin_load_addr);
        cpuSetIP(bin_load_ip);
        cpuSetCS(bin_load_seg);
        cpuSetDS(0);
        cpuSetES(0);
        cpuSetSP(0xFFFF);
        cpuSetSS(0);
    }
    else
        init_dos(argc - 1, argv + 1);

    struct sigaction timer_action, exit_action;
    exit_action.sa_handler = exit_handler;
    timer_action.sa_handler = timer_alarm;
    sigemptyset(&exit_action.sa_mask);
    sigemptyset(&timer_action.sa_mask);
    exit_action.sa_flags = timer_action.sa_flags = 0;
    sigaction(SIGALRM, &timer_action, NULL);
    // Install an exit handler to allow exit functions to run
    sigaction(SIGHUP, &exit_action, NULL);
    sigaction(SIGINT, &exit_action, NULL);
    sigaction(SIGQUIT, &exit_action, NULL);
    sigaction(SIGPIPE, &exit_action, NULL);
    sigaction(SIGTERM, &exit_action, NULL);
    struct itimerval itv;
    itv.it_interval.tv_sec = 0;
    itv.it_interval.tv_usec = 54925;
    itv.it_value.tv_sec = 0;
    itv.it_value.tv_usec = 54925;
    setitimer(ITIMER_REAL, &itv, 0);
    if(!skip_init_bios)
        init_bios_mem();
    video_init_mem();
    // EMU2_DUMPMEM=lo-count-file[,lo-count-file...]: dump physical ranges on exit
    // (catches every exit() path, incl. CP/M-style terminations that skip INT 21/4C).
    if(getenv("EMU2_DUMPMEM"))
        atexit(dump_mem_ranges);
    while(1)
    {
        exit_cpu = 0;
        execute();
        emulator_update();
    }
}
