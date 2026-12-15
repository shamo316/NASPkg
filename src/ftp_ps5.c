/* NASPkg - PS5 extras for the FTP server, ported from ps5-payload-dev/ftpsrv
   (https://github.com/ps5-payload-dev/ftpsrv, GPL-3.0-or-later):
   - SELF to ELF: downloading a signed system binary (SELF) gives the
     decrypted ELF inside it (self.c, self-prospero.c; the PS5 part is
     derived from idlesauce/ps5-self-pager).
   - MTRW: remounts /system, /system_ex and /preinst writable (cmd-prospero.c).
   SHA-256 by Brad Conte (public domain), as bundled with ftpsrv.
   Copyright (C) 2025-2026 John Törnblom; NASPkg changes GPL-3.0-or-later. */
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <memory.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/mman.h>
#include <sys/stat.h>
#ifdef __PROSPERO__
#include <sys/_iovec.h>
#include <sys/mount.h>
#include <ps5/kernel.h>
#endif

#include "ftp_ps5.h"

#define IO_COPY_BUFSIZE 0x100000

/* ---------------- sha256.h / sha256.c ---------------- */


/*************************** HEADER FILES ***************************/

/****************************** MACROS ******************************/
#define SHA256_BLOCK_SIZE 32            // SHA256 outputs a 32 byte digest

/**************************** DATA TYPES ****************************/
typedef struct {
	uint8_t data[64];
	uint32_t datalen;
	unsigned long long bitlen;
	uint32_t state[8];
} SHA256_CTX;

/*********************** FUNCTION DECLARATIONS **********************/
void sha256_init(SHA256_CTX *ctx);
void sha256_update(SHA256_CTX *ctx, const uint8_t data[], size_t len);
void sha256_final(SHA256_CTX *ctx, uint8_t hash[]);



/*************************** HEADER FILES ***************************/

/****************************** MACROS ******************************/
#define ROTLEFT(a,b) (((a) << (b)) | ((a) >> (32-(b))))
#define ROTRIGHT(a,b) (((a) >> (b)) | ((a) << (32-(b))))

#define CH(x,y,z) (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x,y,z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0(x) (ROTRIGHT(x,2) ^ ROTRIGHT(x,13) ^ ROTRIGHT(x,22))
#define EP1(x) (ROTRIGHT(x,6) ^ ROTRIGHT(x,11) ^ ROTRIGHT(x,25))
#define SIG0(x) (ROTRIGHT(x,7) ^ ROTRIGHT(x,18) ^ ((x) >> 3))
#define SIG1(x) (ROTRIGHT(x,17) ^ ROTRIGHT(x,19) ^ ((x) >> 10))

/**************************** VARIABLES *****************************/
static const uint32_t k[64] = {
	0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
	0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
	0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
	0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
	0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
	0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
	0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
	0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

/*********************** FUNCTION DEFINITIONS ***********************/
void sha256_transform(SHA256_CTX *ctx, const uint8_t data[])
{
	uint32_t a, b, c, d, e, f, g, h, i, j, t1, t2, m[64];

	for (i = 0, j = 0; i < 16; ++i, j += 4)
		m[i] = (data[j] << 24) | (data[j + 1] << 16) | (data[j + 2] << 8) | (data[j + 3]);
	for ( ; i < 64; ++i)
		m[i] = SIG1(m[i - 2]) + m[i - 7] + SIG0(m[i - 15]) + m[i - 16];

	a = ctx->state[0];
	b = ctx->state[1];
	c = ctx->state[2];
	d = ctx->state[3];
	e = ctx->state[4];
	f = ctx->state[5];
	g = ctx->state[6];
	h = ctx->state[7];

	for (i = 0; i < 64; ++i) {
		t1 = h + EP1(e) + CH(e,f,g) + k[i] + m[i];
		t2 = EP0(a) + MAJ(a,b,c);
		h = g;
		g = f;
		f = e;
		e = d + t1;
		d = c;
		c = b;
		b = a;
		a = t1 + t2;
	}

	ctx->state[0] += a;
	ctx->state[1] += b;
	ctx->state[2] += c;
	ctx->state[3] += d;
	ctx->state[4] += e;
	ctx->state[5] += f;
	ctx->state[6] += g;
	ctx->state[7] += h;
}

void sha256_init(SHA256_CTX *ctx)
{
	ctx->datalen = 0;
	ctx->bitlen = 0;
	ctx->state[0] = 0x6a09e667;
	ctx->state[1] = 0xbb67ae85;
	ctx->state[2] = 0x3c6ef372;
	ctx->state[3] = 0xa54ff53a;
	ctx->state[4] = 0x510e527f;
	ctx->state[5] = 0x9b05688c;
	ctx->state[6] = 0x1f83d9ab;
	ctx->state[7] = 0x5be0cd19;
}

void sha256_update(SHA256_CTX *ctx, const uint8_t data[], size_t len)
{
	uint32_t i;

	for (i = 0; i < len; ++i) {
		ctx->data[ctx->datalen] = data[i];
		ctx->datalen++;
		if (ctx->datalen == 64) {
			sha256_transform(ctx, ctx->data);
			ctx->bitlen += 512;
			ctx->datalen = 0;
		}
	}
}

void sha256_final(SHA256_CTX *ctx, uint8_t hash[])
{
	uint32_t i;

	i = ctx->datalen;

	// Pad whatever data is left in the buffer.
	if (ctx->datalen < 56) {
		ctx->data[i++] = 0x80;
		while (i < 56)
			ctx->data[i++] = 0x00;
	}
	else {
		ctx->data[i++] = 0x80;
		while (i < 64)
			ctx->data[i++] = 0x00;
		sha256_transform(ctx, ctx->data);
		memset(ctx->data, 0, 56);
	}

	// Append to the padding the total message's length in bits and transform.
	ctx->bitlen += ctx->datalen * 8;
	ctx->data[63] = ctx->bitlen;
	ctx->data[62] = ctx->bitlen >> 8;
	ctx->data[61] = ctx->bitlen >> 16;
	ctx->data[60] = ctx->bitlen >> 24;
	ctx->data[59] = ctx->bitlen >> 32;
	ctx->data[58] = ctx->bitlen >> 40;
	ctx->data[57] = ctx->bitlen >> 48;
	ctx->data[56] = ctx->bitlen >> 56;
	sha256_transform(ctx, ctx->data);

	// Since this implementation uses little endian byte ordering and SHA uses big endian,
	// reverse all the bytes when copying the final state to the output hash.
	for (i = 0; i < 4; ++i) {
		hash[i]      = (ctx->state[0] >> (24 - i * 8)) & 0x000000ff;
		hash[i + 4]  = (ctx->state[1] >> (24 - i * 8)) & 0x000000ff;
		hash[i + 8]  = (ctx->state[2] >> (24 - i * 8)) & 0x000000ff;
		hash[i + 12] = (ctx->state[3] >> (24 - i * 8)) & 0x000000ff;
		hash[i + 16] = (ctx->state[4] >> (24 - i * 8)) & 0x000000ff;
		hash[i + 20] = (ctx->state[5] >> (24 - i * 8)) & 0x000000ff;
		hash[i + 24] = (ctx->state[6] >> (24 - i * 8)) & 0x000000ff;
		hash[i + 28] = (ctx->state[7] >> (24 - i * 8)) & 0x000000ff;
	}
}

/* ---------------- self.h ---------------- */




/**
 * Magic integer (little endian) that all PS4 or PS5 SELF files starts with.
 **/
#define SELF_PS4_MAGIC 0x1D3D154F
#define SELF_PS5_MAGIC 0xEEF51454


/**
 * Data structure for PS4 and PS5 SELF file headers.
 **/
typedef struct self_head {
  uint32_t magic;
  uint8_t version;
  uint8_t mode;
  uint8_t endian;
  uint8_t attrs;
  uint32_t key_type;
  uint16_t header_size;
  uint16_t meta_size;
  uint64_t file_size;
  uint16_t num_entries;
  uint16_t flags;
} self_head_t;


/**
 * Data structure present in PS4 and PS5 SELF files that encodes additional
 * information about segments in the embedded ELF file.
 **/
typedef struct self_entry {
  struct __attribute__((packed)) {
    uint8_t is_ordered: 1;
    uint8_t is_encrypted: 1;
    uint8_t is_signed: 1;
    uint8_t is_compressed: 1;
    uint8_t unknown0 : 4;
    uint8_t window_bits : 3;
    uint8_t has_blocks : 1;
    uint8_t block_bits : 4;
    uint8_t has_digest : 1;
    uint8_t has_extents : 1;
    uint8_t unknown1 : 2;
    uint16_t segment_index : 16;
    uint32_t unknown2 : 28;
  } props;
  uint64_t offset;
  uint64_t enc_size;
  uint64_t dec_size;
} self_entry_t;


/**
 * Data structure that captures extended information associated with an ELF file.
 **/
typedef struct self_exinfo {
  uint64_t authid;
  uint64_t type;
  uint64_t app_version;
  uint64_t fw_version;
  uint8_t digest[0x20];
} self_exinfo_t;



void* self_map_segment(int fd, const Elf64_Phdr *phdr, size_t ind);

/* ---------------- io.c ---------------- */
int
io_nread(int fd, void* buf, size_t n) {
  int r;

  while((r=read(fd, buf, n)) < 0) {
    if(errno == EINTR) {
      continue;
    }
    return -1;
  }

  if(r != n) {
    errno = EIO;
    return -1;
  }

  return 0;
}


int
io_nwrite(int fd, const void* buf, size_t n) {
  int r;

  while((r=write(fd, buf, n)) < 0) {
    if(errno == EINTR) {
      continue;
    }
    return -1;
  }

  if(r != n) {
    errno = EIO;
    return -1;
  }

  return 0;
}


int
io_ncopy(int fd_in, int fd_out, size_t size) {
  size_t copied = 0;
  void* buf;
  ssize_t n;

  if(!(buf=malloc(IO_COPY_BUFSIZE))) {
    return -1;
  }

  while(copied < size) {
    n = size - copied;
    if(n > IO_COPY_BUFSIZE) {
      n = IO_COPY_BUFSIZE;
    }

    if(io_nread(fd_in, buf, n)) {
      free(buf);
      return -1;
    }
    if(io_nwrite(fd_out, buf, n)) {
      free(buf);
      return -1;
    }

    copied += n;
  }

  free(buf);
  return 0;
}


int
io_pread(int fd, void* buf, size_t n, off_t off) {
  int r;

  while((r=pread(fd, buf, n, off)) < 0) {
    if(errno == EINTR) {
      continue;
    }
    return -1;
  }

  if(r != n) {
    errno = EIO;
    return -1;
  }

  return 0;
}


int
io_pwrite(int fd, const void* buf, size_t n, off_t off) {
  int r;

  while((r=pwrite(fd, buf, n, off)) < 0) {
    if(errno == EINTR) {
      continue;
    }
    return -1;
  }

  if(r != n) {
    errno = EIO;
    return -1;
  }

  return 0;
}


int
io_pcopy(int fd_in, int fd_out, off_t off_in, off_t off_out, size_t size) {
  size_t copied = 0;
  void* buf;
  ssize_t n;

  if(!(buf=malloc(IO_COPY_BUFSIZE))) {
    return -1;
  }

  while(copied < size) {
    n = size - copied;
    if(n > IO_COPY_BUFSIZE) {
      n = IO_COPY_BUFSIZE;
    }

    if(io_pread(fd_in, buf, n, off_in)) {
      free(buf);
      return -1;
    }
    if(io_pwrite(fd_out, buf, n, off_out)) {
      free(buf);
      return -1;
    }

    off_out += n;
    off_in += n;
    copied += n;
  }

  free(buf);
  return 0;
}

/* ---------------- self-prospero.c ---------------- */
#ifdef __PROSPERO__
// Derived from https://github.com/idlesauce/ps5-self-pager







/**
 *
 **/
#define SUPERPAGE_SIZE 0x200000


/**
 *
 **/
static intptr_t KERNEL_ADDRESS_PAGER_TABLE     = 0;
static intptr_t KERNEL_ADDRESS_PAGER_OPS_VNODE = 0;
static intptr_t KERNEL_ADDRESS_PAGER_OPS_SELF  = 0;


/**
 *
 **/
static void*
mmap_self(void *addr, size_t len, int prot, int flags, int fd, off_t offset) {
  void *data;

  if(!KERNEL_ADDRESS_PAGER_TABLE ||
     !KERNEL_ADDRESS_PAGER_OPS_VNODE ||
     !KERNEL_ADDRESS_PAGER_OPS_SELF) {
    errno = ENOSYS;
    return MAP_FAILED;
  }

  // make vnode pagerops point to selfpagerops
  if(kernel_setlong(KERNEL_ADDRESS_PAGER_TABLE + 2*8,
		    KERNEL_ADDRESS_PAGER_OPS_SELF)) {
    return MAP_FAILED;
  }

  data = mmap(addr, len, prot, flags, fd, offset);

  // restore vnode pagerops
  if(kernel_setlong(KERNEL_ADDRESS_PAGER_TABLE + 2*8,
		    KERNEL_ADDRESS_PAGER_OPS_VNODE)) {
    return MAP_FAILED;
  }

  return data;
}


void*
self_map_segment(int fd, const Elf64_Phdr *phdr, size_t ind) {
  off_t offset = ind << 32;
  uint64_t aligned_vaddr;

  if(kernel_get_fw_version() >= 0x9000000) {
    // for example, for this segment:
    // Index  Type     VirtAddr     FileSize   MemSize    Align
    // 8      PT_LOAD  0xedf7e10    0xce8b98   0xce8b98   0x4000
    // the kernel expects 0x1f4000 in the lower 32 bits, by providing 0 it tells
    // us in the klogs:
    //    self_pager.c(122) self_pager_seg_decode_pindex: off=0, diff=0x1f4000
    aligned_vaddr = phdr->p_vaddr & ~(phdr->p_align - 1);
    offset |= aligned_vaddr & (SUPERPAGE_SIZE - 1);
  }

  return mmap_self(0, phdr->p_filesz, PROT_READ,
		   MAP_PRIVATE | MAP_ALIGNED(phdr->p_align),
		   fd, offset);
}


/**
 * Resolve kernel ponters that we need.
 **/
static void __attribute__((constructor))
self_prospero_constructor(void) {
  switch(kernel_get_fw_version() >> 16) {
  case 0x100:
  case 0x101:
  case 0x102:
  case 0x105:
  case 0x110:
  case 0x111:
  case 0x112:
    KERNEL_ADDRESS_PAGER_TABLE = KERNEL_ADDRESS_DATA_BASE + 0xC27C40;
    break;

  case 0x113:
  case 0x114:
    KERNEL_ADDRESS_PAGER_TABLE = KERNEL_ADDRESS_DATA_BASE + 0xC27CA0;
    break;

  case 0x200:
    KERNEL_ADDRESS_PAGER_TABLE = KERNEL_ADDRESS_DATA_BASE + 0xC4EF60;
    break;

  case 0x220:
  case 0x225:
  case 0x226:
    KERNEL_ADDRESS_PAGER_TABLE = KERNEL_ADDRESS_DATA_BASE + 0xC4EFA0;
    break;

  case 0x230:
  case 0x250:
  case 0x270:
    KERNEL_ADDRESS_PAGER_TABLE = KERNEL_ADDRESS_DATA_BASE + 0xC4F120;
    break;

  case 0x300:
  case 0x310:
  case 0x320:
  case 0x321:
    KERNEL_ADDRESS_PAGER_TABLE = KERNEL_ADDRESS_DATA_BASE + 0xCAF8C0;
    break;

  case 0x400:
  case 0x402:
  case 0x403:
  case 0x450:
  case 0x451:
    KERNEL_ADDRESS_PAGER_TABLE = KERNEL_ADDRESS_DATA_BASE + 0xD20840;
    break;

  case 0x500:
  case 0x502:
  case 0x510:
  case 0x550:
    KERNEL_ADDRESS_PAGER_TABLE = KERNEL_ADDRESS_DATA_BASE + 0xE0FEF0;
    break;

  case 0x600:
  case 0x602:
  case 0x650:
    KERNEL_ADDRESS_PAGER_TABLE = KERNEL_ADDRESS_DATA_BASE + 0xE30410;
    break;

  case 0x700:
  case 0x701:
    KERNEL_ADDRESS_PAGER_TABLE = KERNEL_ADDRESS_DATA_BASE + 0xE310C0;
    break;

  case 0x720:
  case 0x740:
  case 0x760:
  case 0x761:
    KERNEL_ADDRESS_PAGER_TABLE = KERNEL_ADDRESS_DATA_BASE + 0xE31180;
    break;

  case 0x800:
  case 0x820:
  case 0x840:
  case 0x860:
    KERNEL_ADDRESS_PAGER_TABLE = KERNEL_ADDRESS_DATA_BASE + 0xE31250;
    break;

  case 0x900:
  case 0x905:
  case 0x920:
  case 0x940:
  case 0x960:
    KERNEL_ADDRESS_PAGER_TABLE = KERNEL_ADDRESS_DATA_BASE + 0xDE0420;
    break;

  case 0x1000:
  case 0x1001:
  case 0x1020:
  case 0x1040:
  case 0x1060:
    KERNEL_ADDRESS_PAGER_TABLE = KERNEL_ADDRESS_DATA_BASE + 0xDE04F0;
    break;

  case 0x1100:
  case 0x1120:
    KERNEL_ADDRESS_PAGER_TABLE = KERNEL_ADDRESS_DATA_BASE + 0xDF1940;
    break;

  case 0x1140:
  case 0x1160:
    KERNEL_ADDRESS_PAGER_TABLE = KERNEL_ADDRESS_DATA_BASE + 0xDF1960;
    break;

  case 0x1200:
  case 0x1202:
  case 0x1220:
  case 0x1240:
  case 0x1260:
  case 0x1270:
    KERNEL_ADDRESS_PAGER_TABLE = KERNEL_ADDRESS_DATA_BASE + 0xDF2860;
    break;

  case 0x1300:
  case 0x1320:
    KERNEL_ADDRESS_PAGER_TABLE = KERNEL_ADDRESS_DATA_BASE + 0xE038D0;
    break;

  case 0x1340:
  case 0x1342:
  case 0x1360:
    KERNEL_ADDRESS_PAGER_TABLE = KERNEL_ADDRESS_DATA_BASE + 0xE03910;
    break;

  case 0x1400:
  case 0x1410:
  case 0x1420:
  case 0x1422:
  case 0x1423:
    KERNEL_ADDRESS_PAGER_TABLE = KERNEL_ADDRESS_DATA_BASE + 0xE13E00;
    break;

  default:
    return;
  }

  KERNEL_ADDRESS_PAGER_OPS_VNODE = kernel_getlong(KERNEL_ADDRESS_PAGER_TABLE + 2 * 8);
  KERNEL_ADDRESS_PAGER_OPS_SELF = kernel_getlong(KERNEL_ADDRESS_PAGER_TABLE + 7 * 8);
}

#else
void* self_map_segment(int fd, const Elf64_Phdr *phdr, size_t ind) {
  errno = ENOSYS;
  return MAP_FAILED;
}
#endif

/* ---------------- self.c ---------------- */
/**
 * A global lock that address race conditions that may occur when
 * threads atempt to read several SELF files at the same time.
 **/
static pthread_mutex_t g_mutex = PTHREAD_MUTEX_INITIALIZER;


/**
 * Decrypt and copy an encrypted ELF segment.
 **/
static int
decrypt_segment(int self_fd, int elf_fd, const Elf64_Phdr* phdr, size_t ind) {
  uint8_t* data = MAP_FAILED;
  int err = 0;

  pthread_mutex_lock(&g_mutex);

  if((data=self_map_segment(self_fd, phdr, ind)) == MAP_FAILED) {
    err = -1;

  } else if(mlock(data, phdr->p_filesz)) {
    err = -1;

  } else if(io_pwrite(elf_fd, data, phdr->p_filesz, phdr->p_offset)) {
    err = -1;
  }

  if(data != MAP_FAILED) {
    munmap(data, phdr->p_filesz);
  }

  pthread_mutex_unlock(&g_mutex);

  return err;
}


/**
 * Copy a plaintext ELF segment.
 **/
static int
copy_segment(int from_fd, off_t from_start, int to_fd, off_t to_start,
	     size_t size) {
  return io_pcopy(from_fd, to_fd, from_start, to_start, size);
}


/**
 * Compute the SHA256 sum of a file.
 **/
static int
sha256sum(int fd, uint8_t hash[SHA256_BLOCK_SIZE]) {
  uint8_t buf[0x1000] = {0};
  SHA256_CTX sha256;
  struct stat st;
  off_t n;

  if(fstat(fd, &st)) {
    return -1;
  }

  sha256_init(&sha256);
  for(off_t off=0; off<st.st_size;) {
    if((n=pread(fd, buf, sizeof(buf), off)) < 0) {
      return -1;
    }
    sha256_update(&sha256, buf, n);
    off += n;
  }
  sha256_final(&sha256, hash);

  return 0;
}


/**
 * Add zero padding between off and off+len.
 **/
static int
zeropad(int fd, off_t off, off_t len) {
  struct stat st;
  void *buf;
  size_t n;

  if(fstat(fd, &st)) {
    return -1;
  }

  if(st.st_size >= off+len) {
    return 0;
  }

  if(!(buf=calloc(1, IO_COPY_BUFSIZE))) {
    return -1;
  }

  for(off_t i=st.st_size; i<off+len; i+=IO_COPY_BUFSIZE) {
    n = IO_COPY_BUFSIZE;
    if(i+n > off+len) {
      n = off+len-i;
    }
    if(io_pwrite(fd, buf, n, i)) {
      free(buf);
      return -1;
    }
  }

  free(buf);
  return 0;
}


static size_t
self_get_elfsize_fd(int fd) {
  self_head_t head;
  Elf64_Ehdr ehdr;
  Elf64_Phdr phdr;
  off_t elf_off;
  size_t size = 0;

  if(io_nread(fd, &head, sizeof(head))) {
    return 0;
  }

  if(head.magic != SELF_PS4_MAGIC && head.magic != SELF_PS5_MAGIC) {
    return 0;
  }

  if(lseek(fd, head.num_entries * sizeof(self_entry_t), SEEK_CUR) < 0) {
    return 0;
  }

  elf_off = lseek(fd, 0, SEEK_CUR);
  if(io_nread(fd, &ehdr, sizeof(ehdr))) {
    return 0;
  }

  if(ehdr.e_ident[0] != 0x7f || ehdr.e_ident[1] != 'E' ||
     ehdr.e_ident[2] != 'L'  || ehdr.e_ident[3] != 'F') {
    return 0;
  }

  if(lseek(fd, elf_off + ehdr.e_phoff, SEEK_SET) < 0) {
    return 0;
  }

  for(int i=0; i<ehdr.e_phnum; i++) {
    if(io_nread(fd, &phdr, sizeof(phdr))) {
      return 0;
    }
    if(phdr.p_offset + phdr.p_filesz > size) {
      size = phdr.p_offset + phdr.p_filesz;
    }
  }

  return size;
}


size_t
self_get_elfsize(const char* path) {
  size_t size;
  int fd;

  if((fd=open(path, O_RDONLY, 0)) < 0) {
    return -1;
  }

  size = self_get_elfsize_fd(fd);
  close(fd);

  return size;
}


int
self_extract_elf(int self_fd, int elf_fd) {
  uint8_t hash[SHA256_BLOCK_SIZE];
  self_exinfo_t extinfo;
  self_entry_t* entries;
  self_entry_t* entry;
  self_head_t head;
  Elf64_Ehdr ehdr;
  Elf64_Phdr phdr;
  size_t elf_size;
  off_t elf_off;
  off_t off;

  // Ensure wholes in the ELF file are all zeroed out
  elf_size = self_get_elfsize_fd(self_fd);
  if(zeropad(elf_fd, 0, elf_size)) {
    return -1;
  }
  lseek(self_fd, 0, SEEK_SET);

  // Read the SELF header
  if(io_nread(self_fd, &head, sizeof(head))) {
    return -1;
  }

  // Sanity check the SELF header
  if(head.magic != SELF_PS4_MAGIC && head.magic != SELF_PS5_MAGIC) {
    errno = ENOEXEC;
    return -1;
  }

  // Read SELF entries
  if(!(entries=calloc(head.num_entries, sizeof(self_entry_t)))) {
    return -1;
  }
  if(io_nread(self_fd, entries, head.num_entries * sizeof(self_entry_t))) {
    free(entries);
    return -1;
  }

  // Remember the position of the ELF header bundled within the SELF file
  if((elf_off=lseek(self_fd, 0, SEEK_CUR)) < 0) {
    free(entries);
    return -1;
  }

  // Read the ELF header
  if(io_nread(self_fd, &ehdr, sizeof(ehdr))) {
    free(entries);
    return -1;
  }

  // Sanity check the ELF header
  if(ehdr.e_ident[0] != 0x7f || ehdr.e_ident[1] != 'E' ||
     ehdr.e_ident[2] != 'L'  || ehdr.e_ident[3] != 'F') {
    free(entries);
    errno = ENOEXEC;
    return -1;
  }

#if 0
  // Drop section headers
  ehdr.e_shnum = 0;
  ehdr.e_shoff = 0;
#endif

  // Skip ahead to the ELF program headers
  if(lseek(self_fd, elf_off + ehdr.e_phoff, SEEK_SET) < 0) {
    free(entries);
    return -1;
  }

  // Write the ELF header
  if(io_nwrite(elf_fd, &ehdr, sizeof(ehdr))) {
    free(entries);
    return -1;
  }

  // Enumerate ELF program headers
  elf_size = ehdr.e_phoff + ehdr.e_phnum * sizeof(phdr);
  for(int i=0; i<ehdr.e_phnum; i++) {
    if(io_nread(self_fd, &phdr, sizeof(phdr))) {
      free(entries);
      return -1;
    }
    if(io_nwrite(elf_fd, &phdr, sizeof(phdr))) {
      free(entries);
      return -1;
    }

    if(!phdr.p_filesz) {
      continue;
    }

    // PT_SCE_VERSION segment is appended at the end of the SELF file
    if(phdr.p_type == 0x6fffff01) {
      if(copy_segment(self_fd, head.file_size, elf_fd, phdr.p_offset,
		      phdr.p_filesz)) {
#if 0 // Some FSELFs are missing the version data, ignore error
	free(entries);
	return -1;
#endif
      }
      continue;
    }

    // Find the SELF entry for this program header
    entry = 0;
    for(int j=0; j<head.num_entries; j++) {
      if(entries[j].props.segment_index == i &&
	 entries[j].props.has_blocks) {
	entry = &entries[j];
	break;
      }
    }
    if(!entry) {
      continue;
    }

    // Decrypt and copy the segment
    if(entry->props.is_encrypted || entry->props.is_compressed) {
      if(decrypt_segment(self_fd, elf_fd, &phdr, i)) {
	free(entries);
	return -1;
      }
    } else if(copy_segment(self_fd, entry->offset, elf_fd, phdr.p_offset,
			   phdr.p_filesz)) {
      free(entries);
      return -1;
    }
  }

  free(entries);

  // Compute the SHA256 sum of the ELF
  if(sha256sum(elf_fd, hash)) {
    return -1;
  }

  // Seek to the SELF extended info
  if((off=lseek(self_fd, 0, SEEK_CUR)) < 0) {
    return -1;
  }
  off = (((off) + (0x10-1)) & ~(0x10-1));
  if(lseek(self_fd, off, SEEK_SET) < 0) {
    return -1;
  }

  // Read the SELF extended info
  if(io_nread(self_fd, &extinfo, sizeof(extinfo))) {
    return -1;
  }

  // Compare the computed ELF SHA256 sum with the expected one
  // available in the SELF extended info
  if(memcmp(hash, extinfo.digest, sizeof(hash))) {
    errno = EBADMSG;
    return -1;
  }

  return 0;
}


int
self_is_valid(const char* path) {
  self_head_t head;
  struct stat st;
  ssize_t n;
  int fd;

  if(stat(path, &st)) {
    return -1;
  }
  if(!S_ISREG(st.st_mode)) {
    return 0;
  }

  if((fd=open(path, O_RDONLY, 0)) < 0) {
    return -1;
  }

  if((n=read(fd, &head, sizeof(head))) < 0) {
    close(fd);
    return -1;
  }

  if(n != sizeof(head)) {
    close(fd);
    return 0;
  }

  if(head.magic != SELF_PS4_MAGIC && head.magic != SELF_PS5_MAGIC) {
    close(fd);
    return 0;
  }

  close(fd);
  return 1;
}

/* ---------------- MTRW (cmd-prospero.c) ---------------- */
#ifdef __PROSPERO__
#define IOVEC_SIZE(x) (sizeof(x) / sizeof(struct iovec))
#define IOVEC_ENTRY(x) {(void*)(uintptr_t)(x ? x : 0), x ? strlen(x)+1 : 0}

static int remount(const char *dev, const char *path) {
  struct iovec iov[] = {
    IOVEC_ENTRY("from"),      IOVEC_ENTRY(dev),
    IOVEC_ENTRY("fspath"),    IOVEC_ENTRY(path),
    IOVEC_ENTRY("fstype"),    IOVEC_ENTRY("exfatfs"),
    IOVEC_ENTRY("large"),     IOVEC_ENTRY("yes"),
    IOVEC_ENTRY("timezone"),  IOVEC_ENTRY("static"),
    IOVEC_ENTRY("async"),     IOVEC_ENTRY(NULL),
    IOVEC_ENTRY("ignoreacl"), IOVEC_ENTRY(NULL),
  };
  return nmount(iov, IOVEC_SIZE(iov), MNT_UPDATE);
}

int ftp_ps5_mtrw(const char **failed) {
  if(remount("/dev/ssd0.preinst", "/preinst"))     { *failed = "/preinst"; return -1; }
  if(remount("/dev/ssd0.system", "/system"))       { *failed = "/system"; return -1; }
  if(remount("/dev/ssd0.system_ex", "/system_ex")) { *failed = "/system_ex"; return -1; }
  return 0;
}
#else
int ftp_ps5_mtrw(const char **failed) {
  *failed = "/system";
  errno = ENOSYS;
  return -1;
}
#endif
