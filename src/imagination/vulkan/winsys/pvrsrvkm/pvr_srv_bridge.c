/*
 * Copyright © 2022 Imagination Technologies Ltd.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice (including the next
 * paragraph) shall be included in all copies or substantial portions of the
 * Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

/*
 * Services DDK bridge for the pvrsrvkm winsys.  The connection, memory
 * (heap enumeration, device-memory context, client heaps, PMRs, range
 * reservation and mapping) and sync-primitive paths are selected between DDK
 * 1.11.5425693 and 1.13.5776728 by pvr_srv_bridge_sel.h; for 1.13 the command
 * numbers and payloads come from the generated, assert-proved
 * pvr_srv_bridge_ddk113.h.  The job bridges (RGXTQ/RGXCMP/RGXTA3D) are still
 * 1.11-only and refuse to run under 1.13 rather than emit a 1.11 command.
 * Handles and user pointers are 8 bytes on the wire whatever the client's
 * word size (the kernel is 64-bit), so arrays of handles or pointers are widened to uint64_t
 * before a call; that is what lets the same code run as an armv7 and an arm64 client. Where
 * the Mesa interface asks for something 1.11 does not have, the function says so.
 */

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <xf86drm.h>

#include "fw-api/pvr_rogue_fwif_ddk111.h"
/* Unconditional on purpose.  Guarding this with PVR_SRV_DDK_VERSION == 113
 * silently skipped it in the real meson build, where the macro is not defined
 * on the command line and only gets its default from pvr_srv_bridge_sel.h
 * further down.  The header is standalone (stddef/stdint only). */
#include "fw-api/pvr_rogue_fwif_ddk113.h"
#include "fw-api/pvr_rogue_fwif_shared.h"
#include "pvr_device_info.h"
#include "pvr_macros.h"
#include "pvr_srv.h"
#include "pvr_srv_bridge.h"
#include "pvr_srv_bridge_ddk111.h"
#include "pvr_srv_bridge_sel.h"
#include "pvr_types.h"
#include "util/log.h"
#include "util/macros.h"
#include "vk_log.h"
#include "pvr_env.h"

#define vk_bridge_err(vk_err, bridge_func, bridge_ret)  \
   (fprintf(stderr, "PVR-ERR: %s error=%u errno=%s\n",  \
            bridge_func, (unsigned)(bridge_ret).eError, \
            strerror(errno)),                           \
    vk_errorf(NULL, vk_err, "%s failed", bridge_func))

/* A kernel handle as Mesa keeps it. Handles are small, but on a 32-bit client one that does
 * not fit would be silently cut, so say it once. */
static inline void *h_ptr(uint64_t h)
{
   if (sizeof(void *) < sizeof(uint64_t) && (h >> 32)) {
      static bool warned;
      if (!warned) {
         warned = true;
         mesa_loge("pvrsrvkm: kernel handle 0x%" PRIx64 " does not fit a pointer", h);
      }
   }
   return (void *)(uintptr_t)h;
}

static inline uint64_t h64(const void *p)
{
   return (uint64_t)(uintptr_t)p;
}

/* An array of n handles or pointers as the kernel reads it: n uint64_t. */
static uint64_t *widen(void *const *array, uint32_t n)
{
   if (!n || !array)
      return NULL;
   uint64_t *out = malloc(n * sizeof(uint64_t));
   if (!out)
      return NULL;
   for (uint32_t i = 0; i < n; i++)
      out[i] = h64(array[i]);
   return out;
}

/* Packed client CCB sizes come as (initial log2, max log2) byte pairs. A max of 0 means "the
 * kernel's default", and on 1.11 that default (from the vendor build config, 2^15 for transfer
 * and compute) can be below Mesa's initial size, which the kernel rejects. Ask for at least the
 * initial size instead. */
static uint32_t ddk111_ccb_sizes(uint32_t packed, unsigned pairs)
{
   for (unsigned i = 0; i < pairs; i++) {
      const unsigned shift = 16 * i;
      const uint32_t size = (packed >> shift) & 0xff;
      const uint32_t max = (packed >> (shift + 8)) & 0xff;

      if (size && max < size)
         packed = (packed & ~(0xffu << (shift + 8))) | (size << (shift + 8));
   }
   return packed;
}

/* 1.17's reset framework command has no flags word, so Mesa passes it with size 0. 1.11's
 * (RGXFWIF_RF_CMD) starts with ui32Flags and the kernel cannot allocate a 0 byte framework
 * buffer, so pass the flags word, 0: framework disabled. */
static const uint32_t ddk111_rf_cmd_disabled;

#define RF_CMD_SIZE(size) ((size) ? (size) : sizeof(ddk111_rf_cmd_disabled))
#define RF_CMD(size, cmd) h64((size) ? (const void *)(cmd) : &ddk111_rf_cmd_disabled)

static int pvr_srv_bridge_call(int fd,
                               uint8_t bridge_id,
                               uint32_t function_id,
                               void *input,
                               uint32_t input_buffer_size,
                               void *output,
                               uint32_t output_buffer_size)
{
   struct drm_srvkm_cmd cmd = {
      .bridge_id = bridge_id,
      .bridge_func_id = function_id,
      .in_data_ptr = (uint64_t)(uintptr_t)input,
      .out_data_ptr = (uint64_t)(uintptr_t)output,
      .in_data_size = input_buffer_size,
      .out_data_size = output_buffer_size,
   };

   if (pvr_env_once("PVR_SRV_TRACE_BRIDGES"))
      fprintf(stderr,
              "pvr-srv-bridge: group=%u function=%u in=%u out=%u\n",
              bridge_id,
              function_id,
              input_buffer_size,
              output_buffer_size);

   int ret = drmIoctl(fd, DRM_IOCTL_SRVKM_CMD, &cmd);
   if (unlikely(ret))
      return ret;

   VG(VALGRIND_MAKE_MEM_DEFINED(output, output_buffer_size));

   return 0U;
}

#define CALL(fd, group, func, in, out) \
   pvr_srv_bridge_call(fd, group, func, in, sizeof(*(in)), out, sizeof(*(out)))

/* XCLIPSE: the RGX destroy calls answer RETRY in eError (not as the ioctl result) while the
 * firmware still holds the object, and then the object stays alive. Giving up there is not
 * safe on 1.11: its freelist keeps a bare pointer to our freelist PMR (no reference), so once
 * we free that BO the next freelist reconstruction after a GPU recovery maps freed pages and
 * the kernel panics. Retry until the kernel lets go; about 5 s, then report the error. */
#define PVR_SRV_DESTROY_RETRIES 5000U

#define CALL_DESTROY(fd, group, func, in, out)                          \
   ({                                                                   \
      int _result;                                                      \
      uint32_t _tries = 0;                                              \
      while (true) {                                                    \
         (out)->eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED;              \
         _result = CALL(fd, group, func, in, out);                      \
         if (_result || (out)->eError != PVR_SRV_ERROR_RETRY ||         \
             ++_tries >= PVR_SRV_DESTROY_RETRIES)                       \
            break;                                                      \
         usleep(1000);                                                  \
      }                                                                 \
      _result;                                                          \
   })

#if PVR_SRV_DDK_VERSION == 113
#define PVR_SRV_EMPTY_IN_SIZE(in) 0U
#else
#define PVR_SRV_EMPTY_IN_SIZE(in) sizeof(in)
#endif

/* 1.11 has no services init command on the DRM node: a connection is all it takes. */
VkResult pvr_srv_init_module(int fd, enum pvr_srvkm_module_type module)
{
   return VK_SUCCESS;
}

/* 1.11's timelines live on /dev/pvr_sync, which can force a timeline to software-only but
 * cannot create or advance software fences (pvr_fd_sync_kernel.h: RENAME and FORCE_SW_ONLY
 * only). The software fence calls fail; pvr_srv_sync exports a signaled sync as -1 instead. */
VkResult pvr_srv_set_timeline_sw_only(int sw_timeline_fd)
{
   if (ioctl(sw_timeline_fd, _IO('W', 5)) < 0) {
      return vk_errorf(NULL,
                       VK_ERROR_OUT_OF_HOST_MEMORY,
                       "PVR_SYNC_IOC_FORCE_SW_ONLY failed, Errno: %s",
                       strerror(errno));
   }

   return VK_SUCCESS;
}

VkResult pvr_srv_create_sw_fence(int sw_timeline_fd,
                                 int *new_fence_fd,
                                 uint64_t *sync_pt_idx)
{
   return vk_errorf(NULL,
                    VK_ERROR_FEATURE_NOT_PRESENT,
                    "services 1.11 has no software fences");
}

VkResult pvr_srv_sw_sync_timeline_increment(int sw_timeline_fd,
                                            uint64_t *sync_pt_idx)
{
   return vk_errorf(NULL,
                    VK_ERROR_FEATURE_NOT_PRESENT,
                    "services 1.11 has no software fences");
}

VkResult pvr_srv_connection_create(int fd, uint64_t *const bvnc_out)
{
   pvr_srv_in_connect in = {
      .ui32Flags = PVR_SRV_FLAGS_CLIENT_64BIT_COMPAT |
                   PVR_SRV_FLAGS_NO_HWPERF_CLIENT_STREAM,
      .ui32ClientBuildOptions = PVR_SRV_CLIENT_BUILD_OPTIONS,
      .ui32ClientDDKVersion = PVR_SRV_DDK_VERSION_PACKED,
      .ui32ClientDDKBuild = PVR_SRV_DDK_VERSION_BUILD,
   };
   pvr_srv_out_connect out = { .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED };

   int result = CALL(fd,
                     PVR_SRV_BRIDGE_SRVCORE,
                     PVR_SRV_FN_SRVCORE_CONNECT,
                     &in,
                     &out);
   if (result || out.eError != PVR_SRV_OK) {
      return vk_bridge_err(VK_ERROR_INITIALIZATION_FAILED,
                           "PVR_SRV_BRIDGE_SRVCORE_CONNECT",
                           out);
   }

   *bvnc_out = out.ui64PackedBvnc;

   return VK_SUCCESS;
}

void pvr_srv_connection_destroy(int fd)
{
   pvr_srv_in_disconnect in = { 0 };
   pvr_srv_out_disconnect out = { .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED };

   int result = pvr_srv_bridge_call(fd,
                                    PVR_SRV_BRIDGE_SRVCORE,
                                    PVR_SRV_FN_SRVCORE_DISCONNECT,
                                    &in,
                                    PVR_SRV_EMPTY_IN_SIZE(in),
                                    &out,
                                    sizeof(out));
   if (result || out.eError != PVR_SRV_OK)
      vk_bridge_err(VK_ERROR_UNKNOWN, "PVR_SRV_BRIDGE_SRVCORE_DISCONNECT", out);
}

/* 1.11 has no multicore query: the GE8320 is one core with no multicore capabilities. */
VkResult pvr_srv_get_multicore_info(int fd,
                                    uint32_t caps_size,
                                    uint64_t *caps,
                                    uint32_t *num_cores)
{
   if (caps && caps_size)
      memset(caps, 0, caps_size * sizeof(*caps));
   if (num_cores)
      *num_cores = 1;

   return VK_SUCCESS;
}

VkResult pvr_srv_alloc_sync_primitive_block(int fd,
                                            void **const handle_out,
                                            void **const pmr_out,
                                            uint32_t *const size_out,
                                            uint32_t *const addr_out)
{
   pvr_srv_in_allocsyncprimitiveblock in = { 0 };
   pvr_srv_out_allocsyncprimitiveblock out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = pvr_srv_bridge_call(fd,
                                    PVR_SRV_BRIDGE_SYNC,
                                    PVR_SRV_FN_SYNC_ALLOCSYNCPRIMITIVEBLOCK,
                                    &in,
                                    PVR_SRV_EMPTY_IN_SIZE(in),
                                    &out,
                                    sizeof(out));
   if (result || out.eError != PVR_SRV_OK) {
      return vk_bridge_err(VK_ERROR_INITIALIZATION_FAILED,
                           "PVR_SRV_BRIDGE_SYNC_ALLOCSYNCPRIMITIVEBLOCK",
                           out);
   }

   *handle_out = h_ptr(out.hSyncHandle);
   *pmr_out = h_ptr(out.hhSyncPMR);
   *size_out = out.ui32SyncPrimBlockSize;
   *addr_out = out.ui32SyncPrimVAddr;

   return VK_SUCCESS;
}

void pvr_srv_free_sync_primitive_block(int fd, void *handle)
{
   pvr_srv_in_freesyncprimitiveblock in = { .hSyncHandle = h64(handle) };
   pvr_srv_out_freesyncprimitiveblock out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = CALL(fd,
                     PVR_SRV_BRIDGE_SYNC,
                     PVR_SRV_FN_SYNC_FREESYNCPRIMITIVEBLOCK,
                     &in,
                     &out);
   if (result || out.eError != PVR_SRV_OK) {
      vk_bridge_err(VK_ERROR_UNKNOWN,
                    "PVR_SRV_BRIDGE_SYNC_FREESYNCPRIMITIVEBLOCK",
                    out);
   }
}

VkResult
pvr_srv_set_sync_primitive(int fd, void *handle, uint32_t index, uint32_t value)
{
   pvr_srv_in_syncprimset in = {
      .hSyncHandle = h64(handle),
      .ui32Index = index,
      .ui32Value = value,
   };
   pvr_srv_out_syncprimset out = { .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED };

   int result =
      CALL(fd, PVR_SRV_BRIDGE_SYNC, PVR_SRV_FN_SYNC_SYNCPRIMSET, &in, &out);
   if (result || out.eError != PVR_SRV_OK)
      return vk_bridge_err(VK_ERROR_UNKNOWN, "PVR_SRV_BRIDGE_SYNC_SYNCPRIMSET", out);

   return VK_SUCCESS;
}

VkResult pvr_srv_get_heap_count(int fd, uint32_t *const heap_count_out)
{
   pvr_srv_in_heapcfgheapcount in = { .ui32HeapConfigIndex = 0 };
   pvr_srv_out_heapcfgheapcount out = { .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED };

   int result =
      CALL(fd, PVR_SRV_BRIDGE_MM, PVR_SRV_FN_MM_HEAPCFGHEAPCOUNT, &in, &out);
   if (result || out.eError != PVR_SRV_OK) {
      return vk_bridge_err(VK_ERROR_INITIALIZATION_FAILED,
                           "PVR_SRV_BRIDGE_MM_HEAPCFGHEAPCOUNT",
                           out);
   }

   *heap_count_out = out.ui32NumHeaps;

   return VK_SUCCESS;
}

VkResult pvr_srv_int_heap_create(int fd,
                                 pvr_dev_addr_t base_address,
                                 uint64_t size,
                                 uint32_t log2_page_size,
                                 void *server_memctx,
                                 void **const server_heap_out)
{
   pvr_srv_in_devmemintheapcreate in = {
      .hDevmemCtx = h64(server_memctx),
      .sHeapBaseAddr = base_address.addr,
      .uiHeapLength = size,
      .ui32Log2DataPageSize = log2_page_size,
   };
   pvr_srv_out_devmemintheapcreate out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result =
      CALL(fd, PVR_SRV_BRIDGE_MM, PVR_SRV_FN_MM_DEVMEMINTHEAPCREATE, &in, &out);
   if (result || out.eError != PVR_SRV_OK) {
      return vk_bridge_err(VK_ERROR_INITIALIZATION_FAILED,
                           "PVR_SRV_BRIDGE_MM_DEVMEMINTHEAPCREATE",
                           out);
   }

   *server_heap_out = h_ptr(out.hDevmemHeapPtr);

   return VK_SUCCESS;
}

void pvr_srv_int_heap_destroy(int fd, void *server_heap)
{
   pvr_srv_in_devmemintheapdestroy in = { .hDevmemHeap = h64(server_heap) };
   pvr_srv_out_devmemintheapdestroy out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result =
      CALL(fd, PVR_SRV_BRIDGE_MM, PVR_SRV_FN_MM_DEVMEMINTHEAPDESTROY, &in, &out);
   if (result || out.eError != PVR_SRV_OK) {
      vk_bridge_err(VK_ERROR_INITIALIZATION_FAILED,
                    "PVR_SRV_BRIDGE_MM_DEVMEMINTHEAPDESTROY",
                    out);
   }
}

/* This bridge function allows to independently query heap name and heap
 * details, i-e buffer/base_address/size/reserved_size/log2_page_size pointers
 * are allowed to be NULL.
 */
VkResult pvr_srv_get_heap_details(int fd,
                                  uint32_t heap_index,
                                  uint32_t buffer_size,
                                  char *const buffer_out,
                                  pvr_dev_addr_t *const base_address_out,
                                  uint64_t *const size_out,
                                  uint64_t *const reserved_size_out,
                                  uint32_t *const log2_page_size_out)
{
   char name[PVR_SRV_DEVMEM_HEAPNAME_MAXLENGTH];
   pvr_srv_in_heapcfgheapdetails in = {
      .ui32HeapConfigIndex = 0,
      .ui32HeapIndex = heap_index,
      .ui32HeapNameBufSz = buffer_out ? buffer_size : sizeof(name),
      .puiHeapNameOut = h64(buffer_out ? buffer_out : name),
   };
   pvr_srv_out_heapcfgheapdetails out = {
      .puiHeapNameOut = in.puiHeapNameOut,
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result =
      CALL(fd, PVR_SRV_BRIDGE_MM, PVR_SRV_FN_MM_HEAPCFGHEAPDETAILS, &in, &out);
   if (result || out.eError != PVR_SRV_OK) {
      return vk_bridge_err(VK_ERROR_INITIALIZATION_FAILED,
                           "PVR_SRV_BRIDGE_MM_HEAPCFGHEAPDETAILS",
                           out);
   }

   if (buffer_out)
      VG(VALGRIND_MAKE_MEM_DEFINED(buffer_out, buffer_size));

   if (base_address_out)
      *base_address_out = PVR_DEV_ADDR(out.sDevVAddrBase);

   if (size_out)
      *size_out = out.uiHeapLength;

   if (reserved_size_out) {
#if PVR_SRV_HAVE_HEAP_RESERVED_REGION
      /* 1.13 grew uiReservedRegionLength in this payload (which is also why
       * the reply is 44 bytes, not 1.11's 40): the kernel already keeps a
       * carveout at the heap base for Mesa's static data (VDM sync and EOT
       * programs, YUV CSC tables), so take its size instead of assuming one.
       * It can legitimately be 0 on heaps that have no reserved region. */
      *reserved_size_out = out.uiReservedRegionLength;
#else
      /* 1.11 reserves nothing at the heap base, but Mesa places its static
       * data there anyway.  Every client heap is private to our memory
       * context, so the first 64 KiB are simply claimed for it. */
      *reserved_size_out = PVR_SRV_CARVEOUT_SIZE_GRANULARITY;
#endif
   }

   if (log2_page_size_out)
      *log2_page_size_out = out.ui32Log2DataPageSizeOut;

   return VK_SUCCESS;
}

void pvr_srv_int_ctx_destroy(int fd, void *server_memctx)
{
   pvr_srv_in_devmemintctxdestroy in = {
      .hDevmemServerContext = h64(server_memctx),
   };
   pvr_srv_out_devmemintctxdestroy out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result =
      CALL(fd, PVR_SRV_BRIDGE_MM, PVR_SRV_FN_MM_DEVMEMINTCTXDESTROY, &in, &out);
   if (result || out.eError != PVR_SRV_OK) {
      vk_bridge_err(VK_ERROR_INITIALIZATION_FAILED,
                    "PVR_SRV_BRIDGE_MM_DEVMEMINTCTXDESTROY",
                    out);
   }
}

VkResult pvr_srv_int_ctx_create(int fd,
                                void **const server_memctx_out,
                                void **const server_memctx_data_out)
{
   pvr_srv_in_devmemintctxcreate in = { .bbKernelMemoryCtx = false };
   pvr_srv_out_devmemintctxcreate out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result =
      CALL(fd, PVR_SRV_BRIDGE_MM, PVR_SRV_FN_MM_DEVMEMINTCTXCREATE, &in, &out);
   if (result || out.eError != PVR_SRV_OK) {
      return vk_bridge_err(VK_ERROR_INITIALIZATION_FAILED,
                           "PVR_SRV_BRIDGE_MM_DEVMEMINTCTXCREATE",
                           out);
   }

   *server_memctx_out = h_ptr(out.hDevMemServerContext);
   *server_memctx_data_out = h_ptr(out.hPrivData);

   return VK_SUCCESS;
}

VkResult pvr_srv_int_reserve_addr(int fd,
                                  void *server_heap,
                                  pvr_dev_addr_t addr,
                                  uint64_t size,
                                  void **const reservation_out)
{
   pvr_srv_in_devmemintreserverange in = {
      .hDevmemServerHeap = h64(server_heap),
      .sAddress = addr.addr,
      .uiLength = size,
   };
   pvr_srv_out_devmemintreserverange out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = CALL(fd,
                     PVR_SRV_BRIDGE_MM,
                     PVR_SRV_FN_MM_DEVMEMINTRESERVERANGE,
                     &in,
                     &out);
   if (result || out.eError != PVR_SRV_OK) {
      fprintf(stderr, "PVR-ERR: reserva addr=0x%llx size=0x%llx\n",
              (unsigned long long)addr.addr, (unsigned long long)size);
      return vk_bridge_err(VK_ERROR_INITIALIZATION_FAILED,
                           "PVR_SRV_BRIDGE_MM_DEVMEMINTRESERVERANGE",
                           out);
   }

   *reservation_out = h_ptr(out.hReservation);

   return VK_SUCCESS;
}

void pvr_srv_int_unreserve_addr(int fd, void *reservation)
{
   pvr_srv_in_devmemintunreserverange in = { .hReservation = h64(reservation) };
   pvr_srv_out_devmemintunreserverange out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = CALL(fd,
                     PVR_SRV_BRIDGE_MM,
                     PVR_SRV_FN_MM_DEVMEMINTUNRESERVERANGE,
                     &in,
                     &out);
   if (result || out.eError != PVR_SRV_OK) {
      vk_bridge_err(VK_ERROR_INITIALIZATION_FAILED,
                    "PVR_SRV_BRIDGE_MM_DEVMEMINTUNRESERVERANGE",
                    out);
   }
}

VkResult pvr_srv_alloc_pmr(int fd,
                           uint64_t size,
                           uint64_t block_size,
                           uint32_t phy_blocks,
                           uint32_t virt_blocks,
                           uint32_t log2_page_size,
                           uint64_t flags,
                           uint32_t pid,
                           void **const pmr_out)
{
   const char *annotation = "VK PHYSICAL ALLOCATION";
   const uint32_t annotation_size =
      strnlen(annotation, DEVMEM_ANNOTATION_MAX_LEN - 1) + 1;
   uint32_t mapping_table = 0;

   pvr_srv_in_physmemnewrambackedlockedpmr in = {
      .uiSize = size,
      .uiChunkSize = block_size,
      .ui32NumPhysChunks = phy_blocks,
      .ui32NumVirtChunks = virt_blocks,
      .pui32MappingTable = h64(&mapping_table),
      .ui32Log2PageSize = log2_page_size,
      .uiFlags = (uint32_t)flags,
      .ui32AnnotationLength = annotation_size,
      .puiAnnotation = h64(annotation),
      .ui32PID = pid,
#if PVR_SRV_HAVE_PMR_PDUMP_FLAGS
      /* New in 1.13.  Must be present: the server reads sizeof(its own
       * struct) from the bridge buffer, not in_data_size. */
      .ui32PDumpFlags = 0,
#endif
   };
   pvr_srv_out_physmemnewrambackedlockedpmr out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   if (pvr_env_once("PVR_SRV_TRACE_ALLOC_SIZES"))
      fprintf(stderr, "pvr-srv-alloc-pmr: size=%lu block_size=%lu phy_blocks=%u virt_blocks=%u flags=0x%lx\n",
              (unsigned long)size, (unsigned long)block_size, phy_blocks, virt_blocks, (unsigned long)flags);

   int result = CALL(fd,
                     PVR_SRV_BRIDGE_MM,
                     PVR_SRV_FN_MM_PHYSMEMNEWRAMBACKEDLOCKEDPMR,
                     &in,
                     &out);
   if (result || out.eError != PVR_SRV_OK) {
      return vk_bridge_err(VK_ERROR_MEMORY_MAP_FAILED,
                           "PVR_SRV_BRIDGE_MM_PHYSMEMNEWRAMBACKEDLOCKEDPMR",
                           out);
   }

   *pmr_out = h_ptr(out.hPMRPtr);

   return VK_SUCCESS;
}

void pvr_srv_free_pmr(int fd, void *pmr)
{
   pvr_srv_in_pmrunrefunlockpmr in = { .hPMR = h64(pmr) };
   pvr_srv_out_pmrunrefunlockpmr out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result =
      CALL(fd, PVR_SRV_BRIDGE_MM, PVR_SRV_FN_MM_PMRUNREFUNLOCKPMR, &in, &out);
   if (result || out.eError != PVR_SRV_OK)
      vk_bridge_err(VK_ERROR_UNKNOWN, "PVR_SRV_BRIDGE_MM_PMRUNREFUNLOCKPMR", out);
}

#if PVR_SRV_DDK_VERSION == 113
/* Function numbers and payloads taken from the TCL 408's libsrv_um.so, which
 * tries these first and only falls back to 21/19/22/20 when they fail.
 */
#define DDK113_MM_RESERVERANGE2 42U
#define DDK113_MM_UNRESERVERANGE2 43U
#define DDK113_MM_MAPPMR2 44U
#define DDK113_MM_UNMAPPMR2 45U
#define DDK113_MM_RESERVE2_FLAGS_MASK 0x0f16bf33U

struct ddk113_in_reserverange2 {
   uint64_t hDevmemServerHeap;
   uint64_t sAddress;
   uint64_t uiLength;
   uint32_t uiFlags;
} __attribute__((packed));

struct ddk113_in_mappmr2 {
   uint64_t hDevmemServerHeap;
   uint64_t hReservation;
   uint64_t hPMR;
} __attribute__((packed));

VkResult pvr_srv_int_reserve_addr2(int fd,
                                   void *server_heap,
                                   pvr_dev_addr_t addr,
                                   uint64_t size,
                                   uint64_t flags,
                                   void **const reservation_out)
{
   struct ddk113_in_reserverange2 in = {
      .hDevmemServerHeap = h64(server_heap),
      .sAddress = addr.addr,
      .uiLength = size,
      .uiFlags = (uint32_t)flags & DDK113_MM_RESERVE2_FLAGS_MASK,
   };
   pvr_srv_out_devmemintreserverange out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result =
      CALL(fd, PVR_SRV_BRIDGE_MM, DDK113_MM_RESERVERANGE2, &in, &out);
   if (result || out.eError != PVR_SRV_OK) {
      fprintf(stderr,
              "PVR-ERR: reserva2 addr=0x%llx size=0x%llx flags=0x%x error=%u\n",
              (unsigned long long)addr.addr,
              (unsigned long long)size,
              in.uiFlags,
              (unsigned)out.eError);
      return VK_ERROR_FEATURE_NOT_PRESENT;
   }

   *reservation_out = h_ptr(out.hReservation);

   return VK_SUCCESS;
}

void pvr_srv_int_unreserve_addr2(int fd, void *reservation)
{
   pvr_srv_in_devmemintunreserverange in = { .hReservation = h64(reservation) };
   pvr_srv_out_devmemintunreserverange out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result =
      CALL(fd, PVR_SRV_BRIDGE_MM, DDK113_MM_UNRESERVERANGE2, &in, &out);
   if (result || out.eError != PVR_SRV_OK)
      vk_bridge_err(VK_ERROR_UNKNOWN, "DEVMEMINTUNRESERVERANGE2", out);
}

VkResult pvr_srv_int_map_pmr2(int fd,
                              void *server_heap,
                              void *reservation,
                              void *pmr)
{
   struct ddk113_in_mappmr2 in = {
      .hDevmemServerHeap = h64(server_heap),
      .hReservation = h64(reservation),
      .hPMR = h64(pmr),
   };
   pvr_srv_out_devmemintunreserverange out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = CALL(fd, PVR_SRV_BRIDGE_MM, DDK113_MM_MAPPMR2, &in, &out);
   if (result || out.eError != PVR_SRV_OK) {
      return vk_bridge_err(VK_ERROR_MEMORY_MAP_FAILED,
                           "DEVMEMINTMAPPMR2",
                           out);
   }

   return VK_SUCCESS;
}

void pvr_srv_int_unmap_pmr2(int fd, void *reservation)
{
   pvr_srv_in_devmemintunreserverange in = { .hReservation = h64(reservation) };
   pvr_srv_out_devmemintunreserverange out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = CALL(fd, PVR_SRV_BRIDGE_MM, DDK113_MM_UNMAPPMR2, &in, &out);
   if (result || out.eError != PVR_SRV_OK)
      vk_bridge_err(VK_ERROR_UNKNOWN, "DEVMEMINTUNMAPPMR2", out);
}

/* DevmemX, also as used by the TCL 408's libsrv_um.so. */
#define DDK113_MM_XRESERVERANGE 37U
#define DDK113_MM_XUNRESERVERANGE 38U
#define DDK113_MM_XMAPPAGES 39U
#define DDK113_MM_XUNMAPPAGES 40U
/* The only map flags DevmemX accepts: GPU permissions and cache mode. */
#define DDK113_MM_XMAP_FLAGS_MASK 0x0000070fU

struct ddk113_in_xmappages {
   uint64_t hReservation;
   uint64_t hPMR;
   uint32_t ui32PageCount;
   uint32_t ui32PhysPageOffset;
   uint32_t uiFlags;
   uint32_t ui32VirtPageOffset;
} __attribute__((packed));

struct ddk113_in_xunmappages {
   uint64_t hReservation;
   uint32_t ui32VirtPageOffset;
   uint32_t ui32PageCount;
} __attribute__((packed));

VkResult pvr_srv_int_xreserve_addr(int fd,
                                   void *server_heap,
                                   pvr_dev_addr_t addr,
                                   uint64_t size,
                                   void **const reservation_out)
{
   pvr_srv_in_devmemintreserverange in = {
      .hDevmemServerHeap = h64(server_heap),
      .sAddress = addr.addr,
      .uiLength = size,
   };
   pvr_srv_out_devmemintreserverange out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result =
      CALL(fd, PVR_SRV_BRIDGE_MM, DDK113_MM_XRESERVERANGE, &in, &out);
   if (result || out.eError != PVR_SRV_OK) {
      return vk_bridge_err(VK_ERROR_MEMORY_MAP_FAILED,
                           "DEVMEMXINTRESERVERANGE",
                           out);
   }

   *reservation_out = h_ptr(out.hReservation);

   return VK_SUCCESS;
}

void pvr_srv_int_xunreserve_addr(int fd, void *reservation)
{
   pvr_srv_in_devmemintunreserverange in = { .hReservation = h64(reservation) };
   pvr_srv_out_devmemintunreserverange out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result =
      CALL(fd, PVR_SRV_BRIDGE_MM, DDK113_MM_XUNRESERVERANGE, &in, &out);
   if (result || out.eError != PVR_SRV_OK)
      vk_bridge_err(VK_ERROR_UNKNOWN, "DEVMEMXINTUNRESERVERANGE", out);
}

VkResult pvr_srv_int_xmap_pages(int fd,
                                void *reservation,
                                void *pmr,
                                uint32_t page_count,
                                uint32_t phys_page_offset,
                                uint64_t flags)
{
   struct ddk113_in_xmappages in = {
      .hReservation = h64(reservation),
      .hPMR = h64(pmr),
      .ui32PageCount = page_count,
      .ui32PhysPageOffset = phys_page_offset,
      .uiFlags = (uint32_t)flags & DDK113_MM_XMAP_FLAGS_MASK,
      .ui32VirtPageOffset = 0,
   };
   pvr_srv_out_devmemintunreserverange out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = CALL(fd, PVR_SRV_BRIDGE_MM, DDK113_MM_XMAPPAGES, &in, &out);
   if (result || out.eError != PVR_SRV_OK) {
      fprintf(stderr,
              "PVR-ERR: xmap pages=%u offset=%u flags=0x%x\n",
              page_count,
              phys_page_offset,
              in.uiFlags);
      return vk_bridge_err(VK_ERROR_MEMORY_MAP_FAILED,
                           "DEVMEMXINTMAPPAGES",
                           out);
   }

   return VK_SUCCESS;
}

void pvr_srv_int_xunmap_pages(int fd, void *reservation, uint32_t page_count)
{
   struct ddk113_in_xunmappages in = {
      .hReservation = h64(reservation),
      .ui32VirtPageOffset = 0,
      .ui32PageCount = page_count,
   };
   pvr_srv_out_devmemintunreserverange out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = CALL(fd, PVR_SRV_BRIDGE_MM, DDK113_MM_XUNMAPPAGES, &in, &out);
   if (result || out.eError != PVR_SRV_OK)
      vk_bridge_err(VK_ERROR_UNKNOWN, "DEVMEMXINTUNMAPPAGES", out);
}
#else
VkResult pvr_srv_int_xreserve_addr(int fd,
                                   void *server_heap,
                                   pvr_dev_addr_t addr,
                                   uint64_t size,
                                   void **const reservation_out)
{
   return VK_ERROR_FEATURE_NOT_PRESENT;
}

void pvr_srv_int_xunreserve_addr(int fd, void *reservation)
{
}

VkResult pvr_srv_int_xmap_pages(int fd,
                                void *reservation,
                                void *pmr,
                                uint32_t page_count,
                                uint32_t phys_page_offset,
                                uint64_t flags)
{
   return VK_ERROR_FEATURE_NOT_PRESENT;
}

void pvr_srv_int_xunmap_pages(int fd, void *reservation, uint32_t page_count)
{
}

VkResult pvr_srv_int_reserve_addr2(int fd,
                                   void *server_heap,
                                   pvr_dev_addr_t addr,
                                   uint64_t size,
                                   uint64_t flags,
                                   void **const reservation_out)
{
   return VK_ERROR_FEATURE_NOT_PRESENT;
}

void pvr_srv_int_unreserve_addr2(int fd, void *reservation)
{
}

VkResult pvr_srv_int_map_pmr2(int fd,
                              void *server_heap,
                              void *reservation,
                              void *pmr)
{
   return VK_ERROR_FEATURE_NOT_PRESENT;
}

void pvr_srv_int_unmap_pmr2(int fd, void *reservation)
{
}
#endif

VkResult pvr_srv_int_map_pages(int fd,
                               void *reservation,
                               void *pmr,
                               uint32_t page_count,
                               uint32_t page_offset,
                               uint64_t flags,
                               pvr_dev_addr_t addr)
{
   pvr_srv_in_devmemintmappages in = {
      .hReservation = h64(reservation),
      .hPMR = h64(pmr),
      .ui32PageCount = page_count,
      .ui32PhysicalPgOffset = page_offset,
      .uiFlags = (uint32_t)flags,
      .sDevVAddr = addr.addr,
   };
   pvr_srv_out_devmemintmappages out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result =
      CALL(fd, PVR_SRV_BRIDGE_MM, PVR_SRV_FN_MM_DEVMEMINTMAPPAGES, &in, &out);
   if (result || out.eError != PVR_SRV_OK) {
      return vk_bridge_err(VK_ERROR_MEMORY_MAP_FAILED,
                           "PVR_SRV_BRIDGE_MM_DEVMEMINTMAPPAGES",
                           out);
   }

   return VK_SUCCESS;
}

void pvr_srv_int_unmap_pages(int fd,
                             void *reservation,
                             pvr_dev_addr_t dev_addr,
                             uint32_t page_count)
{
   pvr_srv_in_devmemintunmappages in = {
      .hReservation = h64(reservation),
      .sDevVAddr = dev_addr.addr,
      .ui32PageCount = page_count,
   };
   pvr_srv_out_devmemintunmappages out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result =
      CALL(fd, PVR_SRV_BRIDGE_MM, PVR_SRV_FN_MM_DEVMEMINTUNMAPPAGES, &in, &out);
   if (result || out.eError != PVR_SRV_OK)
      vk_bridge_err(VK_ERROR_UNKNOWN, "PVR_SRV_BRIDGE_MM_DEVMEMINTUNMAPPAGES", out);
}

VkResult pvr_srv_int_map_pmr(int fd,
                             void *server_heap,
                             void *reservation,
                             void *pmr,
                             uint64_t flags,
                             void **const mapping_out)
{
   pvr_srv_in_devmemintmappmr in = {
      .hDevmemServerHeap = h64(server_heap),
      .hReservation = h64(reservation),
      .hPMR = h64(pmr),
      .uiMapFlags = (uint32_t)flags,
   };
   pvr_srv_out_devmemintmappmr out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result =
      CALL(fd, PVR_SRV_BRIDGE_MM, PVR_SRV_FN_MM_DEVMEMINTMAPPMR, &in, &out);
   if (result || out.eError != PVR_SRV_OK) {
      return vk_bridge_err(VK_ERROR_MEMORY_MAP_FAILED,
                           "PVR_SRV_BRIDGE_MM_DEVMEMINTMAPPMR",
                           out);
   }

   *mapping_out = h_ptr(out.hMapping);

   return VK_SUCCESS;
}

void pvr_srv_int_unmap_pmr(int fd, void *mapping)
{
   pvr_srv_in_devmemintunmappmr in = { .hMapping = h64(mapping) };
   pvr_srv_out_devmemintunmappmr out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result =
      CALL(fd, PVR_SRV_BRIDGE_MM, PVR_SRV_FN_MM_DEVMEMINTUNMAPPMR, &in, &out);
   if (result || out.eError != PVR_SRV_OK)
      vk_bridge_err(VK_ERROR_UNKNOWN, "PVR_SRV_BRIDGE_MM_DEVMEMINTUNMAPPMR", out);
}

VkResult pvr_srv_physmem_import_dmabuf(int fd,
                                       int buffer_fd,
                                       uint64_t flags,
                                       void **const pmr_out,
                                       uint64_t *const size_out,
                                       uint64_t *const align_out)
{
   pvr_srv_in_physmemimportdmabuf in = {
      .ifd = buffer_fd,
      .uiFlags = (uint32_t)flags,
      .ui32NameSize = 0,
      .puiName = 0,
   };
   pvr_srv_out_physmemimportdmabuf out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = CALL(fd,
                     PVR_SRV_BRIDGE_DMABUF,
                     PVR_SRV_FN_DMABUF_PHYSMEMIMPORTDMABUF,
                     &in,
                     &out);
   if (result || out.eError != PVR_SRV_OK) {
      if (pvr_env_once("PVR_SRV_TRACE_BRIDGES"))
         fprintf(stderr, "pvr-srv-bridge: dma-buf import: rc %d errno %d eError %u\n",
                 result, errno, out.eError);
      return vk_bridge_err(VK_ERROR_INVALID_EXTERNAL_HANDLE,
                           "PVR_SRV_BRIDGE_DMABUF_PHYSMEMIMPORTDMABUF",
                           out);
   }

   *pmr_out = h_ptr(out.hPMRPtr);
   *size_out = out.uiSize;
   *align_out = out.sAlign;

   return VK_SUCCESS;
}

VkResult pvr_srv_physmem_export_dmabuf(int fd, void *pmr, int *const fd_out)
{
   pvr_srv_in_physmemexportdmabuf in = { .hPMR = h64(pmr) };
   pvr_srv_out_physmemexportdmabuf out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = CALL(fd,
                     PVR_SRV_BRIDGE_DMABUF,
                     PVR_SRV_FN_DMABUF_PHYSMEMEXPORTDMABUF,
                     &in,
                     &out);
   if (result || out.eError != PVR_SRV_OK) {
      return vk_bridge_err(VK_ERROR_OUT_OF_HOST_MEMORY,
                           "PVR_SRV_BRIDGE_DMABUF_PHYSMEMEXPORTDMABUF",
                           out);
   }

   *fd_out = out.iFd;

   return VK_SUCCESS;
}

/* 1.11 has no transfer context flags or robustness address, and does not hand back the
 * client and USC PMRs. */
/* 1.13's CreateTransferContext has no robustness-address field (checked
 * against pvr_srv_bridge_ddk113.h, generated from the kernel's
 * rgxtq_bridge.h): the payload is priority, framework cmd, priv data, the
 * packed CCB size and context flags, full stop.  robustness_address is
 * accepted by this function (Mesa always passes one) and silently dropped
 * for 1.13, same as 1.11 already drops it today -- it was never wired on
 * either side of this fork. [SUPUESTO] no evidence either way that 1.13's
 * transfer queue actually supports a robustness address at all; if it did,
 * it would need a different field that this struct does not have.
 *
 * Unlike 1.11, 1.13's out payload does hand back hCLIPMRMem/hUSCPMRMem, so
 * cli_pmr_out/usc_pmr_out are real here instead of always NULL. */
VkResult pvr_srv_rgx_create_transfer_context(int fd,
                                             uint32_t priority,
                                             uint32_t reset_framework_cmd_size,
                                             uint8_t *reset_framework_cmd,
                                             void *priv_data,
                                             uint32_t packed_ccb_size_u8888,
                                             uint32_t context_flags,
                                             uint64_t robustness_address,
                                             void **const cli_pmr_out,
                                             void **const usc_pmr_out,
                                             void **const transfer_context_out)
{
#if PVR_SRV_DDK_VERSION == 113
   (void)robustness_address;

   struct ddk113_in_rgxcreatetransfercontext in = {
      .ui32Priority = priority,
      .ui32FrameworkCmdize = RF_CMD_SIZE(reset_framework_cmd_size),
      .psFrameworkCmd = RF_CMD(reset_framework_cmd_size, reset_framework_cmd),
      .hPrivData = h64(priv_data),
      .ui32PackedCCBSizeU8888 = ddk111_ccb_sizes(packed_ccb_size_u8888, 2),
      .ui32ContextFlags = context_flags,
   };
   struct ddk113_out_rgxcreatetransfercontext out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = CALL(fd,
                     PVR_SRV_BRIDGE_RGXTQ,
                     PVR_SRV_FN_RGXTQ_CREATETRANSFERCONTEXT,
                     &in,
                     &out);
   if (result || out.eError != PVR_SRV_OK) {
      return vk_bridge_err(VK_ERROR_INITIALIZATION_FAILED,
                           "PVR_SRV_BRIDGE_RGXTQ_RGXCREATETRANSFERCONTEXT",
                           out);
   }

   if (cli_pmr_out)
      *cli_pmr_out = h_ptr(out.hCLIPMRMem);

   if (usc_pmr_out)
      *usc_pmr_out = h_ptr(out.hUSCPMRMem);

   *transfer_context_out = h_ptr(out.hTransferContext);

   return VK_SUCCESS;
#else
   struct ddk111_in_rgxcreatetransfercontext in = {
      .ui32Priority = priority,
      .ui32FrameworkCmdize = RF_CMD_SIZE(reset_framework_cmd_size),
      .psFrameworkCmd = RF_CMD(reset_framework_cmd_size, reset_framework_cmd),
      .hPrivData = h64(priv_data),
      .ui32PackedCCBSizeU8888 = ddk111_ccb_sizes(packed_ccb_size_u8888, 2),
   };
   struct ddk111_out_rgxcreatetransfercontext out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = CALL(fd,
                     PVR_SRV_BRIDGE_RGXTQ,
                     DDK111_BRIDGE_RGXTQ_RGXCREATETRANSFERCONTEXT,
                     &in,
                     &out);
   if (result || out.eError != PVR_SRV_OK) {
      return vk_bridge_err(VK_ERROR_INITIALIZATION_FAILED,
                           "PVR_SRV_BRIDGE_RGXTQ_RGXCREATETRANSFERCONTEXT",
                           out);
   }

   if (cli_pmr_out)
      *cli_pmr_out = NULL;

   if (usc_pmr_out)
      *usc_pmr_out = NULL;

   *transfer_context_out = h_ptr(out.hTransferContext);

   return VK_SUCCESS;
#endif
}

void pvr_srv_rgx_destroy_transfer_context(int fd, void *transfer_context)
{
#if PVR_SRV_DDK_VERSION == 113
   struct ddk113_in_rgxdestroytransfercontext in = {
      .hTransferContext = h64(transfer_context),
   };
   struct ddk113_out_rgxdestroytransfercontext out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = CALL_DESTROY(fd,
                     PVR_SRV_BRIDGE_RGXTQ,
                     PVR_SRV_FN_RGXTQ_DESTROYTRANSFERCONTEXT,
                     &in,
                     &out);
   if (result || out.eError != PVR_SRV_OK) {
      vk_bridge_err(VK_ERROR_UNKNOWN,
                    "PVR_SRV_BRIDGE_RGXTQ_RGXDESTROYTRANSFERCONTEXT",
                    out);
   }
   return;
#else
   struct ddk111_in_rgxdestroytransfercontext in = {
      .hTransferContext = h64(transfer_context),
   };
   struct ddk111_out_rgxdestroytransfercontext out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = CALL_DESTROY(fd,
                     PVR_SRV_BRIDGE_RGXTQ,
                     DDK111_BRIDGE_RGXTQ_RGXDESTROYTRANSFERCONTEXT,
                     &in,
                     &out);
   if (result || out.eError != PVR_SRV_OK) {
      vk_bridge_err(VK_ERROR_UNKNOWN,
                    "PVR_SRV_BRIDGE_RGXTQ_RGXDESTROYTRANSFERCONTEXT",
                    out);
   }
#endif
}

/* 1.11 takes client fences per prepare too (none here) and a cache-op sequence number. */
/* PVR_T220_DUMP_CMD=1: non-zero words as byte_offset:value, the same format the
 * vendor captures are printed in, so the two can be compared directly. */
static void ddk113_dump_cmd(const char *label, const void *cmd, size_t size)
{
   const uint32_t *w = cmd;

   fprintf(stderr, "%s", label);
   for (size_t i = 0; i < size / 4; i++) {
      if (w[i])
         fprintf(stderr, " %zu:%x", i * 4, w[i]);
   }
   fprintf(stderr, "\n");
}

#if PVR_SRV_DDK_VERSION == 113
/* 1.11 to 1.13, see struct ddk113_fwif_cmd_transfer. Mesa packs two PBE words per target
 * (ROGUE_NUM_PBESTATE_REG_WORDS_FOR_TRANSFER), so the last three slots are never used. */
static bool ddk113_cmd_transfer_init(struct ddk113_fwif_cmd_transfer *dst,
                                     const struct ddk111_fwif_cmd_transfer *src)
{
   const struct ddk111_fwif_transfer_regs *r = &src->regs;

   if (r->pbe_wordx_mrty[6] || r->pbe_wordx_mrty[7] || r->pbe_wordx_mrty[8] ||
       r->isp_render > UINT32_MAX)
      return false;

   *dst = (struct ddk113_fwif_cmd_transfer){
      .regs = {
         .isp_bgobjvals = r->isp_bgobjvals,
         .usc_pixel_output_ctrl = r->usc_pixel_output_ctrl,
         .usc_clear_register = { r->usc_clear_register0,
                                 r->usc_clear_register1,
                                 r->usc_clear_register2,
                                 r->usc_clear_register3 },
         .isp_mtile_size = r->isp_mtile_size,
         .isp_render_origin = r->isp_render_origin,
         .isp_ctl = r->isp_ctl,
         .isp_aa = r->isp_aa,
         .event_pixel_pds_info = r->event_pixel_pds_info,
         .event_pixel_pds_code = r->event_pixel_pds_code,
         .event_pixel_pds_data = r->event_pixel_pds_data,
         .isp_render = (uint32_t)r->isp_render,
         .pds_bgnd0_base = r->pds_bgnd0_base,
         .pds_bgnd1_base = r->pds_bgnd1_base,
         .pds_bgnd3_sizeinfo = r->pds_bgnd3_sizeinfo,
         .isp_mtile_base = r->isp_mtile_base,
      },
      .flags = src->flags,
   };
   memcpy(dst->regs.pbe_wordx_mrty, r->pbe_wordx_mrty, sizeof(dst->regs.pbe_wordx_mrty));

   return true;
}
#endif

VkResult pvr_srv_rgx_submit_transfer2(int fd,
                                      void *transfer_context,
                                      uint32_t prepare_count,
                                      uint32_t *client_update_count,
                                      void ***update_ufo_sync_prim_block,
                                      uint32_t **update_sync_offset,
                                      uint32_t **update_value,
                                      int32_t check_fence,
                                      int32_t update_timeline_2d,
                                      int32_t update_timeline_3d,
                                      char *update_fence_name,
                                      uint32_t *cmd_size,
                                      uint8_t **fw_command,
                                      uint32_t *tq_prepare_flags,
                                      uint32_t ext_job_ref,
                                      uint32_t sync_pmr_count,
                                      uint32_t *sync_pmr_flags,
                                      void **sync_pmrs,
                                      int32_t *const update_fence_2d_out,
                                      int32_t *const update_fence_3d_out)
{
#if PVR_SRV_DDK_VERSION == 113
   if (!pvr_env_once("PVR_T220_ENABLE_RENDER")) {
      return vk_errorf(NULL,
                       VK_ERROR_FEATURE_NOT_PRESENT,
                       "RGXTQ SubmitTransfer2 is gated; set PVR_T220_ENABLE_RENDER=1");
   }
#endif
   VkResult vk_result = VK_SUCCESS;
   uint32_t *fence_counts = calloc(prepare_count, sizeof(uint32_t));
   uint64_t *null_ptrs = calloc(prepare_count, sizeof(uint64_t));
   uint64_t *update_blocks = calloc(prepare_count, sizeof(uint64_t));
   uint64_t *update_offsets = calloc(prepare_count, sizeof(uint64_t));
   uint64_t *update_values = calloc(prepare_count, sizeof(uint64_t));
   uint64_t *commands = calloc(prepare_count, sizeof(uint64_t));
   uint64_t **blocks = calloc(prepare_count, sizeof(uint64_t *));
   uint64_t *pmrs = widen(sync_pmrs, sync_pmr_count);

#if PVR_SRV_DDK_VERSION == 113
   struct ddk113_fwif_cmd_transfer *cmds113 = calloc(prepare_count, sizeof(*cmds113));
   uint32_t *sizes113 = calloc(prepare_count, sizeof(uint32_t));
#endif

   if (!fence_counts || !null_ptrs || !update_blocks || !update_offsets ||
#if PVR_SRV_DDK_VERSION == 113
       !cmds113 || !sizes113 ||
#endif
       !update_values || !commands || !blocks || (sync_pmr_count && !pmrs)) {
      vk_result = vk_error(NULL, VK_ERROR_OUT_OF_HOST_MEMORY);
      goto out_free;
   }

   for (uint32_t i = 0; i < prepare_count; i++) {
      blocks[i] = widen(update_ufo_sync_prim_block[i], client_update_count[i]);
      if (client_update_count[i] && !blocks[i]) {
         vk_result = vk_error(NULL, VK_ERROR_OUT_OF_HOST_MEMORY);
         goto out_free;
      }
      update_blocks[i] = h64(blocks[i]);
      update_offsets[i] = h64(update_sync_offset[i]);
      update_values[i] = h64(update_value[i]);
#if PVR_SRV_DDK_VERSION == 113
      if (cmd_size[i] != sizeof(struct ddk111_fwif_cmd_transfer) ||
          !ddk113_cmd_transfer_init(&cmds113[i], (const void *)fw_command[i])) {
         vk_result = vk_errorf(NULL,
                               VK_ERROR_INITIALIZATION_FAILED,
                               "transfer command %u does not fit the 1.13 layout",
                               i);
         goto out_free;
      }
      commands[i] = h64(&cmds113[i]);
      sizes113[i] = sizeof(cmds113[i]);
      if (pvr_env_once("PVR_T220_DUMP_CMD"))
         ddk113_dump_cmd("CMDTRANSFER", &cmds113[i], sizeof(cmds113[i]));
#else
      commands[i] = h64(fw_command[i]);
#endif
   }

#if PVR_SRV_DDK_VERSION == 113
   if (pvr_env_once("PVR_T220_DRY_KICK")) {
      vk_result = vk_errorf(NULL, VK_ERROR_FEATURE_NOT_PRESENT, "PVR_T220_DRY_KICK=1");
      goto out_free;
   }

   struct ddk113_in_rgxsubmittransfer2 in = {
      .hTransferContext = h64(transfer_context),
      .ui32PrepareCount = prepare_count,
      .pui32ClientUpdateCount = h64(client_update_count),
      .phUpdateUFOSyncPrimBlock = h64(update_blocks),
      .pui32UpdateSyncOffset = h64(update_offsets),
      .pui32UpdateValue = h64(update_values),
      .hCheckFenceFD = check_fence,
      .h2DUpdateTimeline = update_timeline_2d,
      .h3DUpdateTimeline = update_timeline_3d,
      .puiUpdateFenceName = h64(update_fence_name),
      .pui32CommandSize = h64(sizes113),
      .pui8FWCommand = h64(commands),
      .pui32TQPrepareFlags = h64(tq_prepare_flags),
      .ui32ExtJobRef = ext_job_ref,
      .ui32SyncPMRCount = sync_pmr_count,
      .pui32SyncPMRFlags = h64(sync_pmr_flags),
      .phSyncPMRs = h64(pmrs),
   };
   struct ddk113_out_rgxsubmittransfer2 out = {
      .h2DUpdateFence = -1,
      .h3DUpdateFence = -1,
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = CALL(fd,
                     PVR_SRV_BRIDGE_RGXTQ,
                     PVR_SRV_FN_RGXTQ_SUBMITTRANSFER2,
                     &in,
                     &out);
#else
   /* The v1 bridge: the "2" variants are only built without SUPPORT_SERVER_SYNC_IMPL, which
    * this kernel has. No server syncs are passed (all counts 0). */
   struct ddk111_in_rgxsubmittransfer in = {
      .hTransferContext = h64(transfer_context),
      .ui32ClientCacheOpSeqNum = 0,
      .ui32PrepareCount = prepare_count,
      .pui32ClientFenceCount = h64(fence_counts),
      .phFenceUFOSyncPrimBlock = h64(null_ptrs),
      .pui32FenceSyncOffset = h64(null_ptrs),
      .pui32FenceValue = h64(null_ptrs),
      .pui32ClientUpdateCount = h64(client_update_count),
      .phUpdateUFOSyncPrimBlock = h64(update_blocks),
      .pui32UpdateSyncOffset = h64(update_offsets),
      .pui32UpdateValue = h64(update_values),
      .pui32ServerSyncCount = h64(fence_counts),
      .pui32ServerSyncFlags = h64(null_ptrs),
      .phServerSync = h64(null_ptrs),
      .hCheckFenceFD = check_fence,
      .h2DUpdateTimeline = update_timeline_2d,
      .h3DUpdateTimeline = update_timeline_3d,
      .puiUpdateFenceName = h64(update_fence_name),
      .pui32CommandSize = h64(cmd_size),
      .pui8FWCommand = h64(commands),
      .pui32TQPrepareFlags = h64(tq_prepare_flags),
      .ui32ExtJobRef = ext_job_ref,
      .ui32SyncPMRCount = sync_pmr_count,
      .pui32SyncPMRFlags = h64(sync_pmr_flags),
      .phSyncPMRs = h64(pmrs),
   };
   struct ddk111_out_rgxsubmittransfer out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = CALL(fd,
                     PVR_SRV_BRIDGE_RGXTQ,
                     DDK111_BRIDGE_RGXTQ_RGXSUBMITTRANSFER,
                     &in,
                     &out);
#endif
   if (result || out.eError != PVR_SRV_OK) {
      /* There is no 'retry' VkResult, so treat it as VK_NOT_READY instead. */
      if (result == PVR_SRV_ERROR_RETRY || out.eError == PVR_SRV_ERROR_RETRY)
         vk_result = VK_NOT_READY;
      else
         vk_result = vk_bridge_err(VK_ERROR_OUT_OF_DEVICE_MEMORY,
                                   "PVR_SRV_BRIDGE_RGXTQ_RGXSUBMITTRANSFER",
                                   out);
      goto out_free;
   }

   if (update_fence_2d_out)
      *update_fence_2d_out = out.h2DUpdateFence;

   if (update_fence_3d_out)
      *update_fence_3d_out = out.h3DUpdateFence;

out_free:
   for (uint32_t i = 0; blocks && i < prepare_count; i++)
      free(blocks[i]);
   free(blocks);
#if PVR_SRV_DDK_VERSION == 113
   free(cmds113);
   free(sizes113);
#endif
   free(commands);
   free(update_values);
   free(update_offsets);
   free(update_blocks);
   free(null_ptrs);
   free(fence_counts);
   free(pmrs);
   return vk_result;
}

/* The caller passes Mesa's 1.17 static compute state (rogue_fwif_static_computecontext_state);
 * 1.11 wants its own, with the context state base and robustness address in front. 1.11 has
 * no context flags or deadline here. */
VkResult
pvr_srv_rgx_create_compute_context(int fd,
                                   uint32_t priority,
                                   uint32_t reset_framework_cmd_size,
                                   uint8_t *reset_framework_cmd,
                                   void *priv_data,
                                   uint32_t static_compute_context_state_size,
                                   uint8_t *static_compute_context_state,
                                   uint32_t packed_ccb_size,
                                   uint32_t context_flags,
                                   uint64_t robustness_address,
                                   uint32_t max_deadline_ms,
                                   void **const compute_context_out)
{
#if PVR_SRV_DDK_VERSION == 113
   /*
    * 1.13's CreateComputeContext is closer to what this winsys already wants
    * than 1.11's was: ui64RobustnessAddress, ui32ContextFlags and
    * ui32MaxDeadlineMS are bridge fields here, where 1.11 had to fold the
    * robustness address into the static state and drop the other two.  1.11
    * also carried an sResumeSignalAddr that 1.13 does not have.
    *
    * What still has to be translated is the static state itself.  Mesa hands
    * us the 1.17 shape (56 bytes, 7 registers, no CDM_CONTEXT_STATE_BASE_ADDR);
    * 1.13 wants 64 bytes with that register first.  Proven sizes, see
    * probe/abi_check_fwif113.c.
    */
   const struct rogue_fwif_static_computecontext_state *state117 =
      (const void *)static_compute_context_state;
   struct ddk113_fwif_static_computecontext_state state = { 0 };

   if (static_compute_context_state_size != sizeof(*state117)) {
      return vk_errorf(NULL, VK_ERROR_INITIALIZATION_FAILED,
                       "static compute context state is %u bytes, expected %zu",
                       static_compute_context_state_size, sizeof(*state117));
   }

   /*
    * cdm_context_state_base_addr is deliberately left at zero.  Mesa's 1.17
    * static state has no such field because in 1.17 that register travels in
    * the kick command instead, and img-pvr's working 1.11 port leaves it zero
    * too.  [SUPUESTO for 1.13] If a compute kick ever faults on a null context
    * state base, this is the first thing to suspect.
    */
   state.ctx_switch_regs.cdm_context_pds0 = state117->ctx_switch_regs.cdm_context_pds0;
   state.ctx_switch_regs.cdm_context_pds1 = state117->ctx_switch_regs.cdm_context_pds1;
   state.ctx_switch_regs.cdm_terminate_pds = state117->ctx_switch_regs.cdm_terminate_pds;
   state.ctx_switch_regs.cdm_terminate_pds1 = state117->ctx_switch_regs.cdm_terminate_pds1;
   state.ctx_switch_regs.cdm_resume_pds0 = state117->ctx_switch_regs.cdm_resume_pds0;
   state.ctx_switch_regs.cdm_context_pds0_b = state117->ctx_switch_regs.cdm_context_pds0_b;
   state.ctx_switch_regs.cdm_resume_pds0_b = state117->ctx_switch_regs.cdm_resume_pds0_b;

   struct ddk113_in_rgxcreatecomputecontext in = {
      .ui32Priority = priority,
      .ui32FrameworkCmdize = RF_CMD_SIZE(reset_framework_cmd_size),
      .psFrameworkCmd = RF_CMD(reset_framework_cmd_size, reset_framework_cmd),
      .hPrivData = h64(priv_data),
      .ui32StaticComputeContextStateSize = sizeof(state),
      .psStaticComputeContextState = h64(&state),
      .ui32PackedCCBSizeU88 = ddk111_ccb_sizes(packed_ccb_size, 1),
      .ui32ContextFlags = context_flags,
      .ui64RobustnessAddress = robustness_address,
      .ui32MaxDeadlineMS = max_deadline_ms,
   };
   struct ddk113_out_rgxcreatecomputecontext out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = CALL(fd,
                     PVR_SRV_BRIDGE_RGXCMP,
                     PVR_SRV_FN_RGXCMP_CREATECOMPUTECONTEXT,
                     &in,
                     &out);
   if (result || out.eError != PVR_SRV_OK) {
      return vk_bridge_err(VK_ERROR_INITIALIZATION_FAILED,
                           "PVR_SRV_BRIDGE_RGXCMP_RGXCREATECOMPUTECONTEXT",
                           out);
   }

   *compute_context_out = h_ptr(out.hComputeContext);

   return VK_SUCCESS;
#else
   const struct rogue_fwif_static_computecontext_state *state117 =
      (const void *)static_compute_context_state;
   struct ddk111_fwif_static_computecontext_state state = {
      .robustness_address = robustness_address,
   };

   assert(static_compute_context_state_size == sizeof(*state117));
   state.ctx_switch_regs.cdm_context_pds0 = state117->ctx_switch_regs.cdm_context_pds0;
   state.ctx_switch_regs.cdm_context_pds1 = state117->ctx_switch_regs.cdm_context_pds1;
   state.ctx_switch_regs.cdm_terminate_pds = state117->ctx_switch_regs.cdm_terminate_pds;
   state.ctx_switch_regs.cdm_terminate_pds1 = state117->ctx_switch_regs.cdm_terminate_pds1;
   state.ctx_switch_regs.cdm_resume_pds0 = state117->ctx_switch_regs.cdm_resume_pds0;
   state.ctx_switch_regs.cdm_context_pds0_b = state117->ctx_switch_regs.cdm_context_pds0_b;
   state.ctx_switch_regs.cdm_resume_pds0_b = state117->ctx_switch_regs.cdm_resume_pds0_b;

   struct ddk111_in_rgxcreatecomputecontext in = {
      .ui32Priority = priority,
      .ui32FrameworkCmdize = RF_CMD_SIZE(reset_framework_cmd_size),
      .psFrameworkCmd = RF_CMD(reset_framework_cmd_size, reset_framework_cmd),
      .hPrivData = h64(priv_data),
      .sResumeSignalAddr = 0,
      .ui32StaticComputecontextStateSize = sizeof(state),
      .psStaticComputecontextState = h64(&state),
      .ui32PackedCCBSizeU88 = ddk111_ccb_sizes(packed_ccb_size, 1),
   };
   struct ddk111_out_rgxcreatecomputecontext out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = CALL(fd,
                     PVR_SRV_BRIDGE_RGXCMP,
                     DDK111_BRIDGE_RGXCMP_RGXCREATECOMPUTECONTEXT,
                     &in,
                     &out);
   if (result || out.eError != PVR_SRV_OK) {
      return vk_bridge_err(VK_ERROR_INITIALIZATION_FAILED,
                           "PVR_SRV_BRIDGE_RGXCMP_RGXCREATECOMPUTECONTEXT",
                           out);
   }

   *compute_context_out = h_ptr(out.hComputeContext);

   return VK_SUCCESS;
#endif
}

void pvr_srv_rgx_destroy_compute_context(int fd, void *compute_context)
{
#if PVR_SRV_DDK_VERSION == 113
   struct ddk113_in_rgxdestroycomputecontext in = {
      .hComputeContext = h64(compute_context),
   };
   struct ddk113_out_rgxdestroycomputecontext out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = CALL_DESTROY(fd,
                     PVR_SRV_BRIDGE_RGXCMP,
                     PVR_SRV_FN_RGXCMP_DESTROYCOMPUTECONTEXT,
                     &in,
                     &out);
   if (result || out.eError != PVR_SRV_OK) {
      vk_bridge_err(VK_ERROR_UNKNOWN,
                    "PVR_SRV_BRIDGE_RGXCMP_RGXDESTROYCOMPUTECONTEXT",
                    out);
   }
#else
   struct ddk111_in_rgxdestroycomputecontext in = {
      .hComputeContext = h64(compute_context),
   };
   struct ddk111_out_rgxdestroycomputecontext out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = CALL_DESTROY(fd,
                     PVR_SRV_BRIDGE_RGXCMP,
                     DDK111_BRIDGE_RGXCMP_RGXDESTROYCOMPUTECONTEXT,
                     &in,
                     &out);
   if (result || out.eError != PVR_SRV_OK) {
      vk_bridge_err(VK_ERROR_UNKNOWN,
                    "PVR_SRV_BRIDGE_RGXCMP_RGXDESTROYCOMPUTECONTEXT",
                    out);
   }
#endif
}

/*
 * The compute kick: the one call that actually puts work on the GPU.
 *
 * 1.11's compute kick takes no sync PMRs, work group counts or deadline.
 * 1.13's takes the last three and still takes no sync PMRs, so each version
 * marshals its own struct; see the 1.13 branch for the field-by-field story.
 */
VkResult pvr_srv_rgx_kick_compute2(int fd,
                                   void *compute_context,
                                   uint32_t client_update_count,
                                   void **client_update_ufo_sync_prim_block,
                                   uint32_t *client_update_offset,
                                   uint32_t *client_update_value,
                                   int32_t check_fence,
                                   int32_t update_timeline,
                                   uint32_t cmd_size,
                                   uint8_t *cdm_cmd,
                                   uint32_t ext_job_ref,
                                   uint32_t sync_pmr_count,
                                   uint32_t *sync_pmr_flags,
                                   void **sync_pmrs,
                                   uint32_t num_work_groups,
                                   uint32_t num_work_items,
                                   uint32_t pdump_flags,
                                   uint64_t max_deadline_us,
                                   char *update_fence_name,
                                   int32_t *const update_fence_out)
{
#if PVR_SRV_DDK_VERSION == 113
   /*
    * RGXKickCDM2, bridge (129, 6).  Four differences from the 1.11 call this
    * fork was written against, all of them read off the kernel's own generated
    * header (generated/rogue/rgxcmp_bridge/common_rgxcmp_bridge.h) and proved
    * by probe/abi_check_ddk113.c:
    *
    *   - sizeof(struct ddk113_in_rgxkickcdm2) == 92.  That is also the
    *     in-size the stock vendor client passes for this call. [VERIFICADO]
    *   - There is no ui32ClientFenceCount / ui32ServerSyncCount pair: 1.13
    *     dropped client fences and server syncs from the compute kick, so the
    *     only pre-condition left is the check fence fd.
    *   - ui32NumOfWorkgroups, ui32NumOfWorkitems and ui64DeadlineInus are real
    *     bridge fields.  1.11 had nowhere to put them and this winsys was
    *     dropping them on the floor.
    *   - There are no sync PMR fields at all.  A caller asking for PMR
    *     sync-on-kick cannot be served, so it is told, rather than having its
    *     request silently ignored.
    *
    * ui32ClientCacheOpSeqNum is 0, which means "no cache-op dependency".  This
    * platform has no cache coherency in either direction (connect capability
    * flags 0x200, no bit 0..2), so a caller that wrote the control stream or
    * the shader data with the CPU must have flushed it with CACHE/CACHEOPQUEUE
    * before getting here; passing that call's sequence number instead of 0
    * would let the firmware order the kick behind the flush.  The Mesa-facing
    * signature has no parameter for it.  [PENDIENTE, see FASE4 §]
    */
   if (sync_pmr_count != 0) {
      return vk_errorf(NULL,
                       VK_ERROR_FEATURE_NOT_PRESENT,
                       "RGXKickCDM2 on Services DDK 1.13 has no sync PMR "
                       "fields; refusing to drop %u of them silently",
                       sync_pmr_count);
   }

   if (!cdm_cmd || !compute_context) {
      return vk_errorf(NULL,
                       VK_ERROR_INITIALIZATION_FAILED,
                       "RGXKickCDM2 needs both a compute context and a "
                       "command");
   }

   /*
    * Translate the command, because the two DDKs disagree about where the
    * control stream address lives and getting that wrong is not a soft error:
    * with byte 8 left at zero the CDM fetches its stream from 0x0 and the GPU
    * takes a page fault plus an HWR [VERIFICADO on a SM-T220, 2026-12-23].
    *
    *   1.11 (what pvr_arch_srv_job_compute.c builds, 64 bytes):
    *     tpu_border_colour_table@0, tpu_yuv_csc_table@8, tpu@16,
    *     cdm_ctrl_stream_base@24, then cdm_resume_pds1, flags,
    *     num_temp_regions and five unknown words.
    *   1.13 (what this kernel wants, 32 bytes):
    *     tpu_border_colour_table@0, cdm_ctrl_stream_base@8, u32 TPU@16,
    *     u32 CDM_CONTEXT_PDS1@20, cdm_context_state_base_addr@24.
    *
    * So the stream address moves from byte 24 to byte 8 and the command gets
    * half as long.  The firmware's align-check table fixes the 32; a command of
    * any other length must not reach the server, which would copy ui32CmdSize
    * bytes into a CCB slot sized by its own idea of the struct.
    */
   struct ddk113_fwif_cmd_compute cmd113;

   if (cmd_size == sizeof(struct ddk111_fwif_cmd_compute)) {
      const struct ddk111_fwif_cmd_compute *src = (const void *)cdm_cmd;

      ddk113_cdm_cmd_init(&cmd113, src->regs.cdm_ctrl_stream_base);
      cmd113.tpu_border_colour_table = src->regs.tpu_border_colour_table;
      cmd113.ui32CDMResumePDS1 = src->cdm_resume_pds1;
      /*
       * src->regs.tpu is a u64 in 1.11 and a u32 here.  GE8320 does have BRN
       * 49927 (common/device_info/ge8320.h), so Mesa always sends CR_TPU for
       * it, from a single stream dword: it fits.  Refuse rather than truncate
       * if that ever stops being true.
       */
      if (src->regs.tpu > UINT32_MAX) {
         return vk_errorf(NULL,
                          VK_ERROR_INITIALIZATION_FAILED,
                          "CR_TPU 0x%" PRIx64 " does not fit the 1.13 command",
                          (uint64_t)src->regs.tpu);
      }
      cmd113.ui32TPU = (uint32_t)src->regs.tpu;
      /*
       * tpu_yuv_csc_table has no slot in the 1.13 command.  It is only read by
       * a YUV sampler, which nothing in this path sets up, so dropping a zero
       * is fine and dropping anything else is not.
       */
      if (src->regs.tpu_yuv_csc_table != 0 && !cmd113.tpu_border_colour_table) {
         mesa_logd("pvrsrvkm: dropping tpu_yuv_csc_table, no 1.13 slot");
      }
   } else if (cmd_size == DDK113_FWIF_CMD_COMPUTE_SIZE) {
      /* Already 1.13-shaped; a direct caller, not Mesa. */
      memcpy(&cmd113, cdm_cmd, sizeof(cmd113));
   } else {
      return vk_errorf(NULL,
                       VK_ERROR_INITIALIZATION_FAILED,
                       "CDM command is %u bytes; expected %zu (1.11 shape, to "
                       "be translated) or %u (1.13 shape)",
                       cmd_size,
                       sizeof(struct ddk111_fwif_cmd_compute),
                       DDK113_FWIF_CMD_COMPUTE_SIZE);
   }

   uint64_t *blocks113 =
      widen(client_update_ufo_sync_prim_block, client_update_count);
   if (client_update_count && !blocks113)
      return vk_error(NULL, VK_ERROR_OUT_OF_HOST_MEMORY);

   struct ddk113_in_rgxkickcdm2 in113 = {
      .hComputeContext = h64(compute_context),
      .ui32ClientCacheOpSeqNum = 0,
      .ui32ClientUpdateCount = client_update_count,
      .phClientUpdateUFOSyncPrimBlock = h64(blocks113),
      .pui32ClientUpdateOffset = h64(client_update_offset),
      .pui32ClientUpdateValue = h64(client_update_value),
      .hCheckFenceFd = check_fence,
      .hUpdateTimeline = update_timeline,
      .puiUpdateFenceName = h64(update_fence_name),
      .ui32CmdSize = (uint32_t)sizeof(cmd113),
      .psDMCmd = h64(&cmd113),
      .ui32PDumpFlags = pdump_flags,
      .ui32ExtJobRef = ext_job_ref,
      .ui32NumOfWorkgroups = num_work_groups,
      .ui32NumOfWorkitems = num_work_items,
      .ui64DeadlineInus = max_deadline_us,
   };
   struct ddk113_out_rgxkickcdm2 out113 = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result113 = CALL(fd,
                        PVR_SRV_BRIDGE_RGXCMP,
                        PVR_SRV_FN_RGXCMP_KICKCDM2,
                        &in113,
                        &out113);
   free(blocks113);
   if (result113 || out113.eError != PVR_SRV_OK) {
      /* There is no 'retry' VkResult, so treat it as VK_NOT_READY instead. */
      if (result113 == PVR_SRV_ERROR_RETRY ||
          out113.eError == PVR_SRV_ERROR_RETRY)
         return VK_NOT_READY;

      return vk_bridge_err(VK_ERROR_OUT_OF_DEVICE_MEMORY,
                           "PVR_SRV_BRIDGE_RGXCMP_RGXKICKCDM2",
                           out113);
   }

   *update_fence_out = out113.hUpdateFence;

   return VK_SUCCESS;
#elif PVR_SRV_DDK_VERSION != 111
   /* Job bridges are still 1.11-shaped; see pvr_srv_bridge_sel.h. */
   return PVR_SRV_UNPORTED("RGXCMP KickCDM");
#else
   uint64_t *blocks =
      widen(client_update_ufo_sync_prim_block, client_update_count);
   if (client_update_count && !blocks)
      return vk_error(NULL, VK_ERROR_OUT_OF_HOST_MEMORY);

   /* The v1 bridge, see pvr_srv_rgx_submit_transfer2(). */
   struct ddk111_in_rgxkickcdm in = {
      .hComputeContext = h64(compute_context),
      .ui32ClientCacheOpSeqNum = 0,
      .ui32ClientFenceCount = 0,
      .ui32ClientUpdateCount = client_update_count,
      .phClientUpdateUFOSyncPrimBlock = h64(blocks),
      .pui32ClientUpdateOffset = h64(client_update_offset),
      .pui32ClientUpdateValue = h64(client_update_value),
      .ui32ServerSyncCount = 0,
      .hCheckFenceFd = check_fence,
      .hUpdateTimeline = update_timeline,
      .puiUpdateFenceName = h64(update_fence_name),
      .ui32CmdSize = cmd_size,
      .psDMCmd = h64(cdm_cmd),
      .ui32PDumpFlags = pdump_flags,
      .ui32ExtJobRef = ext_job_ref,
   };
   struct ddk111_out_rgxkickcdm out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = CALL(fd,
                     PVR_SRV_BRIDGE_RGXCMP,
                     DDK111_BRIDGE_RGXCMP_RGXKICKCDM,
                     &in,
                     &out);
   free(blocks);
   if (result || out.eError != PVR_SRV_OK) {
      /* There is no 'retry' VkResult, so treat it as VK_NOT_READY instead. */
      if (result == PVR_SRV_ERROR_RETRY || out.eError == PVR_SRV_ERROR_RETRY)
         return VK_NOT_READY;

      return vk_bridge_err(VK_ERROR_OUT_OF_DEVICE_MEMORY,
                           "PVR_SRV_BRIDGE_RGXCMP_RGXKICKCDM",
                           out);
   }

   *update_fence_out = out.hUpdateFence;

   return VK_SUCCESS;
#endif
}

/* 1.17 creates a dataset of ROGUE_FWIF_NUM_RTDATAS render target datas in one call; 1.11
 * creates a render target, then each HWRT data on its own, referring to the render target by
 * firmware address. Each handle Mesa gets back is one of these; the kick passes its cleanup
 * cookie, and the TA and 3D commands need its firmware address
 * (pvr_srv_rgx_hwrt_data_fw_addr). */
struct pvr_srv_ddk111_render_target {
   uint64_t mem_desc;
   uint32_t fw_addr;
   uint32_t ref_count;
};

struct pvr_srv_ddk111_hwrt_data {
   uint64_t cleanup_cookie;
   uint32_t fw_addr;
   struct pvr_srv_ddk111_render_target *rt;
};

static void pvr_srv_ddk111_render_target_unref(int fd,
                                               struct pvr_srv_ddk111_render_target *rt)
{
   if (--rt->ref_count)
      return;

   struct ddk111_in_rgxdestroyrendertarget in = { .hsRenderTargetMemDesc = rt->mem_desc };
   struct ddk111_out_rgxdestroyrendertarget out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };
   int result = CALL(fd,
                     PVR_SRV_BRIDGE_RGXTA3D,
                     DDK111_BRIDGE_RGXTA3D_RGXDESTROYRENDERTARGET,
                     &in,
                     &out);
   if (result || out.eError != PVR_SRV_OK) {
      vk_bridge_err(VK_ERROR_UNKNOWN,
                    "PVR_SRV_BRIDGE_RGXTA3D_RGXDESTROYRENDERTARGET",
                    out);
   }
   free(rt);
}

uint32_t pvr_srv_rgx_hwrt_data_fw_addr(void *hwrt_data)
{
#if PVR_SRV_DDK_VERSION == 113
   /* 1.13 has no FW address for a HWRTDataSet: the kick takes the kernel handle
    * directly (hKMHWRTDataSet in PVRSRV_BRIDGE_IN_RGXKICKTA3D2). Callers on this
    * version should use the handle itself, not this function; see
    * PVR_PER_ARCH(srv_winsys_render_submit)'s PVR_SRV_DDK_VERSION == 113 branch. */
   (void)hwrt_data;
   return 0;
#else
   return ((struct pvr_srv_ddk111_hwrt_data *)hwrt_data)->fw_addr;
#endif
}

/* 1.13 drops the separate RenderTarget object entirely (no RGXCreateRenderTarget call, no
 * ui32RenderTarget FW address) and creates BOTH double-buffer RTDatas in one bridge call --
 * out.hKmHwRTDataSet0/hKmHwRTDataSet1, matching ROGUE_FWIF_NUM_RTDATAS == 2 exactly. The per-
 * element fields (sPMMlistDevVAddr, ssMacrotileArrayDevVAddr, ssRgnHeaderDevVAddr) are inlined
 * as explicit 0/1 pairs instead of an array; sTailPtrsDevVAddr and ssRTCDevVAddr stay single
 * (1.11 only ever read index 0 of those too, regardless of loop index -- checked against the
 * 1.11 code this replaces). [VERIFICADO] against the kernel's own
 * generated/rogue/rgxta3d_bridge/common_rgxta3d_bridge.h: PVRSRV_BRIDGE_OUT_RGXCREATEHWRTDATASET
 * has ONLY the two handles and eError -- no FW address field at all. That is not an omission
 * in our generator: 1.13 moves the HWRT reference out of the firmware command and into the
 * kick's own bridge payload (hKMHWRTDataSet in PVRSRV_BRIDGE_IN_RGXKICKTA3D2), so the handle
 * itself is all a 1.13 kick ever needs -- there is no FW address to extract here. */
VkResult
pvr_srv_rgx_create_hwrt_dataset(int fd,
                                uint64_t flipped_multi_sample_ctl,
                                uint64_t multi_sample_ctl,
                                const pvr_dev_addr_t *macrotile_array_dev_addrs,
                                const pvr_dev_addr_t *pm_mlist_dev_addrs,
                                const pvr_dev_addr_t *rtc_dev_addrs,
                                const pvr_dev_addr_t *rgn_header_dev_addrs,
                                const pvr_dev_addr_t *tail_ptrs_dev_addrs,
                                const pvr_dev_addr_t *vheap_table_dev_adds,
                                void **free_lists,
                                uint32_t isp_merge_lower_x,
                                uint32_t isp_merge_lower_y,
                                uint32_t isp_merge_scale_x,
                                uint32_t isp_merge_scale_y,
                                uint32_t isp_merge_upper_x,
                                uint32_t isp_merge_upper_y,
                                uint32_t isp_mtile_size,
                                uint32_t mtile_stride,
                                uint32_t ppp_screen,
                                uint32_t rgn_header_size,
                                uint32_t te_aa,
                                uint32_t te_mtile1,
                                uint32_t te_mtile2,
                                uint32_t te_screen,
                                uint32_t tpc_size,
                                uint32_t tpc_stride,
                                uint16_t max_rts,
                                void **hwrt_dataset_out)
{
#if PVR_SRV_DDK_VERSION == 113
   /* RGXFW_MAX_FREELISTS = 2: local, then global -- same as every other caller in this file. */
   uint64_t fl[2] = { h64(free_lists[0]), h64(free_lists[1]) };

   struct ddk113_in_rgxcreatehwrtdataset in = {
      .ssVHeapTableDevVAddr = vheap_table_dev_adds[0].addr,
      .sPMMlistDevVAddr0 = pm_mlist_dev_addrs[0].addr,
      .sPMMlistDevVAddr1 = pm_mlist_dev_addrs[1].addr,
      .phapsFreeLists = h64(fl),
      .ui32PPPScreen = ppp_screen,
      .ui64MultiSampleCtl = multi_sample_ctl,
      .ui64FlippedMultiSampleCtl = flipped_multi_sample_ctl,
      .ui32TPCStride = tpc_stride,
      .sTailPtrsDevVAddr = tail_ptrs_dev_addrs[0].addr,
      .ui32TPCSize = tpc_size,
      .ui32TEScreen = te_screen,
      .ui32TEAA = te_aa,
      .ui32TEMTILE1 = te_mtile1,
      .ui32TEMTILE2 = te_mtile2,
      .ui32MTileStride = mtile_stride,
      .ui32ui32ISPMergeLowerX = isp_merge_lower_x,
      .ui32ui32ISPMergeLowerY = isp_merge_lower_y,
      .ui32ui32ISPMergeUpperX = isp_merge_upper_x,
      .ui32ui32ISPMergeUpperY = isp_merge_upper_y,
      .ui32ui32ISPMergeScaleX = isp_merge_scale_x,
      .ui32ui32ISPMergeScaleY = isp_merge_scale_y,
      .ssMacrotileArrayDevVAddr0 = macrotile_array_dev_addrs[0].addr,
      .ssMacrotileArrayDevVAddr1 = macrotile_array_dev_addrs[1].addr,
      .ssRgnHeaderDevVAddr0 = rgn_header_dev_addrs[0].addr,
      .ssRgnHeaderDevVAddr1 = rgn_header_dev_addrs[1].addr,
      .ssRTCDevVAddr = rtc_dev_addrs[0].addr,
      .ui64uiRgnHeaderSize = rgn_header_size,
      .ui32ui32ISPMtileSize = isp_mtile_size,
      .ui16MaxRTs = max_rts,
   };
   struct ddk113_out_rgxcreatehwrtdataset out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = CALL(fd,
                     PVR_SRV_BRIDGE_RGXTA3D,
                     PVR_SRV_FN_RGXTA3D_CREATEHWRTDATASET,
                     &in,
                     &out);
   if (result || out.eError != PVR_SRV_OK) {
      return vk_bridge_err(VK_ERROR_INITIALIZATION_FAILED,
                           "PVR_SRV_BRIDGE_RGXTA3D_RGXCREATEHWRTDATASET",
                           out);
   }

   hwrt_dataset_out[0] = (void *)(uintptr_t)out.hKmHwRTDataSet0;
   hwrt_dataset_out[1] = (void *)(uintptr_t)out.hKmHwRTDataSet1;

   return VK_SUCCESS;
#else
   struct pvr_srv_ddk111_render_target *rt = calloc(1, sizeof(*rt));
   if (!rt)
      return vk_error(NULL, VK_ERROR_OUT_OF_HOST_MEMORY);

   struct ddk111_in_rgxcreaterendertarget rt_in = {
      .spsVHeapTableDevVAddr = vheap_table_dev_adds[0].addr,
   };
   struct ddk111_out_rgxcreaterendertarget rt_out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };
   int result = CALL(fd,
                     PVR_SRV_BRIDGE_RGXTA3D,
                     DDK111_BRIDGE_RGXTA3D_RGXCREATERENDERTARGET,
                     &rt_in,
                     &rt_out);
   if (result || rt_out.eError != PVR_SRV_OK) {
      free(rt);
      return vk_bridge_err(VK_ERROR_INITIALIZATION_FAILED,
                           "PVR_SRV_BRIDGE_RGXTA3D_RGXCREATERENDERTARGET",
                           rt_out);
   }
   rt->mem_desc = rt_out.hsRenderTargetMemDesc;
   rt->fw_addr = rt_out.ui32sRenderTargetFWDevVAddr;
   rt->ref_count = 1;

   /* RGXFW_MAX_FREELISTS = 2 in 1.11: local, then global. */
   uint64_t fl[2] = { h64(free_lists[0]), h64(free_lists[1]) };
   uint32_t created = 0;
   VkResult vk_result = VK_SUCCESS;

   for (uint32_t i = 0; i < ROGUE_FWIF_NUM_RTDATAS; i++) {
      struct pvr_srv_ddk111_hwrt_data *data = calloc(1, sizeof(*data));
      if (!data) {
         vk_result = vk_error(NULL, VK_ERROR_OUT_OF_HOST_MEMORY);
         break;
      }

      struct ddk111_in_rgxcreatehwrtdata in = {
         .ui32RenderTarget = rt->fw_addr,
         .sPMMlistDevVAddr = pm_mlist_dev_addrs[i].addr,
         .phapsFreeLists = h64(fl),
         .ui32PPPScreen = ppp_screen,
         .ui64MultiSampleCtl = multi_sample_ctl,
         .ui64FlippedMultiSampleCtl = flipped_multi_sample_ctl,
         .ui32TPCStride = tpc_stride,
         .sTailPtrsDevVAddr = tail_ptrs_dev_addrs[0].addr,
         .ui32TPCSize = tpc_size,
         .ui32TEScreen = te_screen,
         .ui32TEAA = te_aa,
         .ui32TEMTILE1 = te_mtile1,
         .ui32TEMTILE2 = te_mtile2,
         .ui32MTileStride = mtile_stride,
         .ui32ui32ISPMergeLowerX = isp_merge_lower_x,
         .ui32ui32ISPMergeLowerY = isp_merge_lower_y,
         .ui32ui32ISPMergeUpperX = isp_merge_upper_x,
         .ui32ui32ISPMergeUpperY = isp_merge_upper_y,
         .ui32ui32ISPMergeScaleX = isp_merge_scale_x,
         .ui32ui32ISPMergeScaleY = isp_merge_scale_y,
         .ssMacrotileArrayDevVAddr = macrotile_array_dev_addrs[i].addr,
         .ssRgnHeaderDevVAddr = rgn_header_dev_addrs[i].addr,
         .ssRTCDevVAddr = rtc_dev_addrs[0].addr,
         .ui64uiRgnHeaderSize = rgn_header_size,
         .ui32ui32ISPMtileSize = isp_mtile_size,
         .ui16MaxRTs = max_rts,
      };
      struct ddk111_out_rgxcreatehwrtdata out = {
         .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
      };

      result = CALL(fd,
                    PVR_SRV_BRIDGE_RGXTA3D,
                    DDK111_BRIDGE_RGXTA3D_RGXCREATEHWRTDATA,
                    &in,
                    &out);
      if (result || out.eError != PVR_SRV_OK) {
         free(data);
         vk_result = vk_bridge_err(VK_ERROR_INITIALIZATION_FAILED,
                                   "PVR_SRV_BRIDGE_RGXTA3D_RGXCREATEHWRTDATA",
                                   out);
         break;
      }

      data->cleanup_cookie = out.hCleanupCookie;
      data->fw_addr = out.ui32FWHWRTData;
      data->rt = rt;
      rt->ref_count++;
      hwrt_dataset_out[i] = data;
      created++;
   }

   if (vk_result != VK_SUCCESS) {
      for (uint32_t i = 0; i < created; i++)
         pvr_srv_rgx_destroy_hwrt_dataset(fd, hwrt_dataset_out[i]);
   }

   /* The datas hold the render target now. */
   pvr_srv_ddk111_render_target_unref(fd, rt);

   return vk_result;
#endif
}

void pvr_srv_rgx_destroy_hwrt_dataset(int fd, void *hwrt_dataset)
{
#if PVR_SRV_DDK_VERSION == 113
   struct ddk113_in_rgxdestroyhwrtdataset in = {
      .hKmHwRTDataSet = (uint64_t)(uintptr_t)hwrt_dataset,
   };
   struct ddk113_out_rgxdestroyhwrtdataset out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = CALL_DESTROY(fd,
                     PVR_SRV_BRIDGE_RGXTA3D,
                     PVR_SRV_FN_RGXTA3D_DESTROYHWRTDATASET,
                     &in,
                     &out);
   if (result || out.eError != PVR_SRV_OK) {
      vk_bridge_err(VK_ERROR_INITIALIZATION_FAILED,
                    "PVR_SRV_BRIDGE_RGXTA3D_RGXDESTROYHWRTDATASET",
                    out);
   }
   return;
#else
   struct pvr_srv_ddk111_hwrt_data *data = hwrt_dataset;
   struct ddk111_in_rgxdestroyhwrtdata in = { .hCleanupCookie = data->cleanup_cookie };
   struct ddk111_out_rgxdestroyhwrtdata out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = CALL_DESTROY(fd,
                     PVR_SRV_BRIDGE_RGXTA3D,
                     DDK111_BRIDGE_RGXTA3D_RGXDESTROYHWRTDATA,
                     &in,
                     &out);
   if (result || out.eError != PVR_SRV_OK) {
      vk_bridge_err(VK_ERROR_INITIALIZATION_FAILED,
                    "PVR_SRV_BRIDGE_RGXTA3D_RGXDESTROYHWRTDATA",
                    out);
   }

   pvr_srv_ddk111_render_target_unref(fd, data->rt);
   free(data);
#endif
}

/* 1.13 adds hMemCtxPrivData up front -- the free list's own memory context,
 * which 1.11 did not pass on this call at all. Field order/names otherwise
 * match 1.11 one for one (just without the doubled "ui32ui32" prefix 1.11
 * uses); proven against the kernel in probe/abi_check_ddk113.c. */
#if PVR_SRV_DDK_VERSION == 113
/* From the TCL 408's libsrv_um.so: takes the handle of the free list's
 * RESERVERANGE2 reservation instead of an address, PMR and offset.
 */
#define DDK113_RGXTA3D_CREATEFREELIST2 16U

struct ddk113_in_rgxcreatefreelist2 {
   uint64_t hMemCtxPrivData;
   uint32_t ui32MaxFLPages;
   uint32_t ui32InitFLPages;
   uint32_t ui32GrowFLPages;
   uint32_t ui32GrowParamThreshold;
   uint64_t hsGlobalFreeList;
   uint32_t bbFreeListCheck;
   uint64_t hsFreeListReservation;
} __attribute__((packed));
#endif

VkResult pvr_srv_rgx_create_free_list(int fd,
                                      void *mem_ctx_priv_data,
                                      uint32_t max_free_list_pages,
                                      uint32_t init_free_list_pages,
                                      uint32_t grow_free_list_pages,
                                      uint32_t grow_param_threshold,
                                      void *global_free_list,
                                      enum pvr_srv_bool free_list_check,
                                      pvr_dev_addr_t free_list_dev_addr,
                                      void *free_list_pmr,
                                      uint64_t pmr_offset,
                                      void *free_list_reservation,
                                      void **const cleanup_cookie_out)
{
#if PVR_SRV_DDK_VERSION == 113
   struct ddk113_in_rgxcreatefreelist in = {
      .hMemCtxPrivData = h64(mem_ctx_priv_data),
      .ui32MaxFLPages = max_free_list_pages,
      .ui32InitFLPages = init_free_list_pages,
      .ui32GrowFLPages = grow_free_list_pages,
      .ui32GrowParamThreshold = grow_param_threshold,
      .hsGlobalFreeList = h64(global_free_list),
      .bbFreeListCheck = free_list_check,
      .spsFreeListDevVAddr = free_list_dev_addr.addr,
      .hsFreeListPMR = h64(free_list_pmr),
      .uiPMROffset = pmr_offset,
   };
   struct ddk113_out_rgxcreatefreelist out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result;

   if (free_list_reservation) {
      struct ddk113_in_rgxcreatefreelist2 in2 = {
         .hMemCtxPrivData = in.hMemCtxPrivData,
         .ui32MaxFLPages = max_free_list_pages,
         .ui32InitFLPages = init_free_list_pages,
         .ui32GrowFLPages = grow_free_list_pages,
         .ui32GrowParamThreshold = grow_param_threshold,
         .hsGlobalFreeList = in.hsGlobalFreeList,
         .bbFreeListCheck = free_list_check,
         .hsFreeListReservation = h64(free_list_reservation),
      };

      result = CALL(fd,
                    PVR_SRV_BRIDGE_RGXTA3D,
                    DDK113_RGXTA3D_CREATEFREELIST2,
                    &in2,
                    &out);
      if (result || out.eError != PVR_SRV_OK) {
         fprintf(stderr,
                 "PVR-ERR: freelist2 error=%u\n",
                 (unsigned)out.eError);
      }
   } else {
      result = CALL(fd,
                    PVR_SRV_BRIDGE_RGXTA3D,
                    PVR_SRV_FN_RGXTA3D_CREATEFREELIST,
                    &in,
                    &out);
   }

   if (result || out.eError != PVR_SRV_OK) {
      return vk_bridge_err(VK_ERROR_INITIALIZATION_FAILED,
                           "PVR_SRV_BRIDGE_RGXTA3D_RGXCREATEFREELIST",
                           out);
   }

   *cleanup_cookie_out = h_ptr(out.hCleanupCookie);

   return VK_SUCCESS;
#else
   struct ddk111_in_rgxcreatefreelist in = {
      .ui32ui32MaxFLPages = max_free_list_pages,
      .ui32ui32InitFLPages = init_free_list_pages,
      .ui32ui32GrowFLPages = grow_free_list_pages,
      .ui32ui32GrowParamThreshold = grow_param_threshold,
      .hsGlobalFreeList = h64(global_free_list),
      .bbFreeListCheck = free_list_check,
      .spsFreeListDevVAddr = free_list_dev_addr.addr,
      .hsFreeListPMR = h64(free_list_pmr),
      .uiPMROffset = pmr_offset,
   };
   struct ddk111_out_rgxcreatefreelist out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = CALL(fd,
                     PVR_SRV_BRIDGE_RGXTA3D,
                     DDK111_BRIDGE_RGXTA3D_RGXCREATEFREELIST,
                     &in,
                     &out);
   if (result || out.eError != PVR_SRV_OK) {
      return vk_bridge_err(VK_ERROR_INITIALIZATION_FAILED,
                           "PVR_SRV_BRIDGE_RGXTA3D_RGXCREATEFREELIST",
                           out);
   }

   *cleanup_cookie_out = h_ptr(out.hCleanupCookie);

   return VK_SUCCESS;
#endif
}

void pvr_srv_rgx_destroy_free_list(int fd, void *cleanup_cookie)
{
#if PVR_SRV_DDK_VERSION == 113
   struct ddk113_in_rgxdestroyfreelist in = { .hCleanupCookie = h64(cleanup_cookie) };
   struct ddk113_out_rgxdestroyfreelist out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = CALL_DESTROY(fd,
                             PVR_SRV_BRIDGE_RGXTA3D,
                             PVR_SRV_FN_RGXTA3D_DESTROYFREELIST,
                             &in,
                             &out);

   if (result || out.eError != PVR_SRV_OK) {
      vk_bridge_err(VK_ERROR_UNKNOWN,
                    "PVR_SRV_BRIDGE_RGXTA3D_RGXDESTROYFREELIST",
                    out);
   }
   return;
#else
   struct ddk111_in_rgxdestroyfreelist in = { .hCleanupCookie = h64(cleanup_cookie) };
   struct ddk111_out_rgxdestroyfreelist out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = CALL_DESTROY(fd,
                             PVR_SRV_BRIDGE_RGXTA3D,
                             DDK111_BRIDGE_RGXTA3D_RGXDESTROYFREELIST,
                             &in,
                             &out);

   if (result || out.eError != PVR_SRV_OK) {
      vk_bridge_err(VK_ERROR_UNKNOWN,
                    "PVR_SRV_BRIDGE_RGXTA3D_RGXDESTROYFREELIST",
                    out);
   }
#endif
}

/* The caller passes Mesa's 1.17 static render state, which carries the TA context switch
 * registers; 1.11 takes those on their own (pRegs) and a static state with the robustness
 * address and the two deadlines. 1.11 has no call stack depth or context flags.
 *
 * 1.13's RGXCreateRenderContext payload has no separate ctx-switch-regs field at
 * all: the TA registers travel inside the static render context state itself,
 * one copy (184 bytes, not per-core-array like Mesa's), matching
 * fw-api/pvr_rogue_fwif_ddk113.h ddk113_fwif_static_rendercontext_state, which
 * probe/abi_check_fwif113.c proves field-by-field and size-for-size against
 * the kernel's RGXFWIF_STATIC_RENDERCONTEXT_STATE and
 * RGXFWIF_TAREGISTERS_CSWITCH. call_stack_depth has no 1.13 field either (same
 * as 1.11 -- it is implied by the VDM call stack address). ui32MaxTADeadlineMS/
 * ui32Max3DDeadlineMS are passed straight from Mesa's UINT32_MAX-for-unlimited
 * convention: [SUPUESTO] unlike 1.11 (measured: 0 means unlimited there, not
 * UINT32_MAX), 1.13's own deadline fields have never been exercised, so there
 * is no measurement yet to justify translating them the same way. */
VkResult
pvr_srv_rgx_create_render_context(int fd,
                                  uint32_t priority,
                                  pvr_dev_addr_t vdm_callstack_addr,
                                  uint32_t call_stack_depth,
                                  uint32_t reset_framework_cmd_size,
                                  uint8_t *reset_framework_cmd,
                                  void *priv_data,
                                  uint32_t static_render_context_state_size,
                                  uint8_t *static_render_context_state,
                                  uint32_t packed_ccb_size,
                                  uint32_t context_flags,
                                  uint64_t robustness_address,
                                  uint32_t max_geom_deadline_ms,
                                  uint32_t max_frag_deadline_ms,
                                  void **const render_context_out)
{
#if PVR_SRV_DDK_VERSION == 113
   (void)call_stack_depth;

   const struct rogue_fwif_static_rendercontext_state *state117 =
      (const void *)static_render_context_state;
   const struct rogue_fwif_ta_regs_cswitch *regs117 = &state117->ctx_switch_geom_regs[0];
   struct ddk113_fwif_static_rendercontext_state state = { 0 };

   if (static_render_context_state_size != sizeof(*state117)) {
      return vk_errorf(NULL, VK_ERROR_INITIALIZATION_FAILED,
                       "static render context state is %u bytes, expected %zu",
                       static_render_context_state_size, sizeof(*state117));
   }

   state.ctx_switch_regs.vdm_context_state_base_addr =
      regs117->vdm_context_state_base_addr;
   state.ctx_switch_regs.vdm_context_state_resume_addr =
      regs117->vdm_context_state_resume_addr;
   state.ctx_switch_regs.ta_context_state_base_addr =
      regs117->ta_context_state_base_addr;
   for (uint32_t i = 0; i < ARRAY_SIZE(state.ctx_switch_regs.ta_state); i++) {
      state.ctx_switch_regs.ta_state[i].vdm_context_store_task0 =
         regs117->ta_state[i].vdm_context_store_task0;
      state.ctx_switch_regs.ta_state[i].vdm_context_store_task1 =
         regs117->ta_state[i].vdm_context_store_task1;
      state.ctx_switch_regs.ta_state[i].vdm_context_store_task2 =
         regs117->ta_state[i].vdm_context_store_task2;
      state.ctx_switch_regs.ta_state[i].vdm_context_resume_task0 =
         regs117->ta_state[i].vdm_context_resume_task0;
      state.ctx_switch_regs.ta_state[i].vdm_context_resume_task1 =
         regs117->ta_state[i].vdm_context_resume_task1;
      state.ctx_switch_regs.ta_state[i].vdm_context_resume_task2 =
         regs117->ta_state[i].vdm_context_resume_task2;
   }

   struct ddk113_in_rgxcreaterendercontext in = {
      .ui32Priority = priority,
      .sVDMCallStackAddr = vdm_callstack_addr.addr,
      .ui32FrameworkCmdSize = RF_CMD_SIZE(reset_framework_cmd_size),
      .psFrameworkCmd = RF_CMD(reset_framework_cmd_size, reset_framework_cmd),
      .hPrivData = h64(priv_data),
      .ui32StaticRenderContextStateSize = sizeof(state),
      .psStaticRenderContextState = h64(&state),
      .ui32PackedCCBSizeU8888 = ddk111_ccb_sizes(packed_ccb_size, 2),
      .ui32ContextFlags = context_flags,
      .ui64RobustnessAddress = robustness_address,
      .ui32MaxTADeadlineMS = max_geom_deadline_ms,
      .ui32Max3DDeadlineMS = max_frag_deadline_ms,
   };
   struct ddk113_out_rgxcreaterendercontext out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = CALL(fd,
                     PVR_SRV_BRIDGE_RGXTA3D,
                     PVR_SRV_FN_RGXTA3D_CREATERENDERCONTEXT,
                     &in,
                     &out);
   if (result || out.eError != PVR_SRV_OK) {
      return vk_bridge_err(VK_ERROR_INITIALIZATION_FAILED,
                           "PVR_SRV_BRIDGE_RGXTA3D_RGXCREATERENDERCONTEXT",
                           out);
   }

   *render_context_out = h_ptr(out.hRenderContext);

   return VK_SUCCESS;
#else
   const struct rogue_fwif_static_rendercontext_state *state117 =
      (const void *)static_render_context_state;
   const struct rogue_fwif_ta_regs_cswitch *regs117 = &state117->ctx_switch_geom_regs[0];
   struct ddk111_fwif_ta_regs_cswitch regs = {
      .vdm_context_state_base_addr = regs117->vdm_context_state_base_addr,
      .vdm_context_state_resume_addr = regs117->vdm_context_state_resume_addr,
      .ta_context_state_base_addr = regs117->ta_context_state_base_addr,
   };
   /* Mesa asks for no limit with UINT_MAX. The 1.11 firmware does not take that as unlimited:
    * it kills any render that runs longer than a few ms (reset reason GUILTY_OVERRUNING), and
    * the 3D job stops partway through its tiles, leaving the rest of the frame unwritten.
    * 0 means no deadline there (a 2.4 s render completes; with 2000 it is killed at ~1.5 s). */
   struct ddk111_fwif_static_rendercontext_state state = {
      .robustness_address = robustness_address,
      .max_ta_deadline_ms = max_geom_deadline_ms == UINT32_MAX ? 0 : max_geom_deadline_ms,
      .max_3d_deadline_ms = max_frag_deadline_ms == UINT32_MAX ? 0 : max_frag_deadline_ms,
   };

   assert(static_render_context_state_size == sizeof(*state117));
   for (uint32_t i = 0; i < ARRAY_SIZE(regs.ta_state); i++) {
      regs.ta_state[i].vdm_context_store_task0 = regs117->ta_state[i].vdm_context_store_task0;
      regs.ta_state[i].vdm_context_store_task1 = regs117->ta_state[i].vdm_context_store_task1;
      regs.ta_state[i].vdm_context_store_task2 = regs117->ta_state[i].vdm_context_store_task2;
      regs.ta_state[i].vdm_context_resume_task0 =
         regs117->ta_state[i].vdm_context_resume_task0;
      regs.ta_state[i].vdm_context_resume_task1 =
         regs117->ta_state[i].vdm_context_resume_task1;
      regs.ta_state[i].vdm_context_resume_task2 =
         regs117->ta_state[i].vdm_context_resume_task2;
   }

   struct ddk111_in_rgxcreaterendercontext in = {
      .ui32Priority = priority,
      .sVDMCallStackAddr = vdm_callstack_addr.addr,
      .ui32FrameworkCmdize = RF_CMD_SIZE(reset_framework_cmd_size),
      .psFrameworkCmd = RF_CMD(reset_framework_cmd_size, reset_framework_cmd),
      .hPrivData = h64(priv_data),
      .ui32CtxSwitchSize = sizeof(regs),
      .psRegs = h64(&regs),
      .ui32StaticRendercontextStateSize = sizeof(state),
      .psStaticRendercontextState = h64(&state),
      .ui32PackedCCBSizeU8888 = ddk111_ccb_sizes(packed_ccb_size, 2),
   };
   struct ddk111_out_rgxcreaterendercontext out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = CALL(fd,
                     PVR_SRV_BRIDGE_RGXTA3D,
                     DDK111_BRIDGE_RGXTA3D_RGXCREATERENDERCONTEXT,
                     &in,
                     &out);
   if (result || out.eError != PVR_SRV_OK) {
      return vk_bridge_err(VK_ERROR_INITIALIZATION_FAILED,
                           "PVR_SRV_BRIDGE_RGXTA3D_RGXCREATERENDERCONTEXT",
                           out);
   }

   *render_context_out = h_ptr(out.hRenderContext);

   return VK_SUCCESS;
#endif
}

void pvr_srv_rgx_destroy_render_context(int fd, void *render_context)
{
#if PVR_SRV_DDK_VERSION == 113
   struct ddk113_in_rgxdestroyrendercontext in = { .hCleanupCookie = h64(render_context) };
   struct ddk113_out_rgxdestroyrendercontext out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = CALL_DESTROY(fd,
                     PVR_SRV_BRIDGE_RGXTA3D,
                     PVR_SRV_FN_RGXTA3D_DESTROYRENDERCONTEXT,
                     &in,
                     &out);
   if (result || out.eError != PVR_SRV_OK) {
      vk_bridge_err(VK_ERROR_UNKNOWN,
                    "PVR_SRV_BRIDGE_RGXTA3D_RGXDESTROYRENDERCONTEXT",
                    out);
   }
   return;
#else
   struct ddk111_in_rgxdestroyrendercontext in = { .hCleanupCookie = h64(render_context) };
   struct ddk111_out_rgxdestroyrendercontext out = {
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = CALL_DESTROY(fd,
                     PVR_SRV_BRIDGE_RGXTA3D,
                     DDK111_BRIDGE_RGXTA3D_RGXDESTROYRENDERCONTEXT,
                     &in,
                     &out);
   if (result || out.eError != PVR_SRV_OK) {
      vk_bridge_err(VK_ERROR_UNKNOWN,
                    "PVR_SRV_BRIDGE_RGXTA3D_RGXDESTROYRENDERCONTEXT",
                    out);
   }
#endif
}

/* 1.11 names the depth and stencil buffers apart (the combined ZS buffer goes in as Z) and
 * the HWRT data by its cleanup cookie; it also takes 3D fences (none here), a cache-op
 * sequence number and whether this TA is the last of the scene. */
/* RGXKICKTA3D2's payload is the biggest single struct ported in this fork, but the shape
 * is solid: read straight from the kernel's generated/rogue/rgxta3d_bridge/common_rgxta3d_bridge.h
 * via DDK113_BRIDGE_RGXTA3D (abi-checked), not guessed. 1.13 drops bbLastTAInScene,
 * ui32ServerTASyncPrims/ui32Server3DSyncPrims, ui32Client3DFenceCount and hSBuffer (none of
 * those exist in the 1.13 struct); hKMHWRTDataSet takes the handle created by
 * pvr_srv_rgx_create_hwrt_dataset() directly -- no cleanup-cookie indirection, no FW address
 * (see that function's comment). The commands inside cmd_geom/
 * cmd_frag_pr/cmd_frag are laid out as measured, see fw-api/pvr_rogue_fwif_ddk113.h PART C.
 * Still gated behind PVR_T220_ENABLE_RENDER=1 while rendering is being brought up. */
/* Mesa builds the commands 1.11-shaped; 1.13 keeps the values and moves them
 * (fw-api/pvr_rogue_fwif_ddk113.h PART C, measured).  The registers 1.13 lacks
 * (YUV CSC table, pixel event code, VDM sync) are at firmware-known offsets in
 * the heap carveouts, see FWIF_*_OFFSET_BYTES in pvr_srv.h. */
static void ddk113_cmd_ta_init(struct ddk113_fwif_cmd_ta *dst,
                               const struct ddk111_fwif_cmd_ta *src)
{
   *dst = (struct ddk113_fwif_cmd_ta){
      .regs = {
         .vdm_ctrl_stream_base = src->regs.vdm_ctrl_stream_base,
         .tpu_border_colour_table = src->regs.tpu_border_colour_table,
         .ppp_ctrl = (uint32_t)src->regs.ppp_ctrl,
         .te_psg = (uint32_t)src->regs.te_psg,
         .tpu = (uint32_t)src->regs.tpu,
         .vdm_context_resume_task0_size =
            (uint32_t)src->regs.vdm_context_resume_task0_size,
         .pds_ctrl = (uint32_t)src->regs.pds_ctrl,
      },
      .flags = src->flags,
      .partial_render_ta_3d_fence = {
         .ufo_addr = src->partial_render_ta_3d_fence.ufo_addr,
         .value = src->partial_render_ta_3d_fence.value,
      },
   };
}

static void ddk113_cmd_3d_init(struct ddk113_fwif_cmd_3d *dst,
                               const struct ddk111_fwif_cmd_3d *src)
{
   const struct ddk111_fwif_3d_regs *r = &src->regs;

   *dst = (struct ddk113_fwif_cmd_3d){
      .regs = {
         .usc_pixel_output_ctrl = r->usc_pixel_output_ctrl,
         .isp_bgobjdepth = r->isp_bgobjdepth,
         .isp_bgobjvals = r->isp_bgobjvals,
         .isp_aa = r->isp_aa,
         .isp_ctl = r->isp_ctl,
         .tpu = r->tpu,
         .event_pixel_pds_info = r->event_pixel_pds_info,
         .event_pixel_pds_data = r->event_pixel_pds_data,
         .isp_scissor_base = r->isp_scissor_base,
         .isp_dbias_base = r->isp_dbias_base,
         .isp_oclqry_base = r->isp_oclqry_base,
         .isp_zlsctl = r->isp_zlsctl,
         .isp_zload_store_base = r->isp_zload_store_base,
         .isp_stencil_load_store_base = r->isp_stencil_load_store_base,
         .tpu_border_colour_table = r->tpu_border_colour_table,
      },
      .flags = src->flags,
      .zls_stride = src->unknown_140[0],
      .sls_stride = src->unknown_140[1],
   };
   memcpy(dst->regs.usc_clear_register,
          r->usc_clear_register,
          sizeof(dst->regs.usc_clear_register));
   memcpy(dst->regs.pbe_word, r->pbe_word, sizeof(dst->regs.pbe_word));
   memcpy(dst->regs.pds_bgnd, r->pds_bgnd, sizeof(dst->regs.pds_bgnd));
   memcpy(dst->regs.pds_pr_bgnd, r->pds_pr_bgnd, sizeof(dst->regs.pds_pr_bgnd));
}

VkResult pvr_srv_rgx_kick_render2(int fd,
                                  void *render_ctx,
                                  uint32_t client_geom_fence_count,
                                  void **client_geom_fence_sync_prim_block,
                                  uint32_t *client_geom_fence_sync_offset,
                                  uint32_t *client_geom_fence_value,
                                  uint32_t client_geom_update_count,
                                  void **client_geom_update_sync_prim_block,
                                  uint32_t *client_geom_update_sync_offset,
                                  uint32_t *client_geom_update_value,
                                  uint32_t client_frag_update_count,
                                  void **client_frag_update_sync_prim_block,
                                  uint32_t *client_frag_update_sync_offset,
                                  uint32_t *client_frag_update_value,
                                  void *pr_fence_ufo_sync_prim_block,
                                  uint32_t client_pr_fence_ufo_sync_offset,
                                  uint32_t client_pr_fence_value,
                                  int32_t check_fence,
                                  int32_t update_timeline,
                                  int32_t *const update_fence_out,
                                  char *update_fence_name,
                                  int32_t check_fence_frag,
                                  int32_t update_timeline_frag,
                                  int32_t *const update_fence_frag_out,
                                  char *update_fence_name_frag,
                                  uint32_t cmd_geom_size,
                                  uint8_t *cmd_geom,
                                  uint32_t cmd_frag_pr_size,
                                  uint8_t *cmd_frag_pr,
                                  uint32_t cmd_frag_size,
                                  uint8_t *cmd_frag,
                                  uint32_t ext_job_ref,
                                  bool kick_geom,
                                  bool kick_pr,
                                  bool kick_frag,
                                  bool abort,
                                  uint32_t pdump_flags,
                                  void *hw_rt_dataset,
                                  void *zs_buffer,
                                  void *msaa_scratch_buffer,
                                  uint32_t sync_pmr_count,
                                  uint32_t *sync_pmr_flags,
                                  void **sync_pmrs,
                                  uint32_t render_target_size,
                                  uint32_t num_draw_calls,
                                  uint32_t num_indices,
                                  uint32_t num_mrts,
                                  uint64_t deadline)
{
#if PVR_SRV_DDK_VERSION == 113
   if (!pvr_env_once("PVR_T220_ENABLE_RENDER")) {
      return vk_errorf(NULL,
                       VK_ERROR_FEATURE_NOT_PRESENT,
                       "RGXTA3D KickTA3D2 is ported but unconfirmed on DDK 1.13 "
                       "(see fw-api/pvr_rogue_fwif_ddk113.h PART C); set "
                       "PVR_T220_ENABLE_RENDER=1 to try it anyway");
   }

   /* Translate what pvr_arch_srv_job_render.c built 1.11-shaped. A direct caller may pass an
    * already 1.13-shaped buffer of the exact native size instead. */
   struct ddk113_fwif_cmd_ta cmd113_ta = { 0 };
   struct ddk113_fwif_cmd_3d cmd113_pr = { 0 };
   struct ddk113_fwif_cmd_3d cmd113_frag = { 0 };

   if (!cmd_geom || cmd_geom_size != sizeof(struct ddk111_fwif_cmd_ta)) {
      if (cmd_geom && cmd_geom_size == sizeof(cmd113_ta)) {
         memcpy(&cmd113_ta, cmd_geom, sizeof(cmd113_ta));
      } else {
         return vk_errorf(NULL,
                          VK_ERROR_INITIALIZATION_FAILED,
                          "RGXKickTA3D2: geometry command is %u bytes, "
                          "expected %zu (1.11-shaped, to translate) or %zu "
                          "(already 1.13-shaped)",
                          cmd_geom_size,
                          sizeof(struct ddk111_fwif_cmd_ta),
                          sizeof(cmd113_ta));
      }
   } else {
      const struct ddk111_fwif_cmd_ta *src = (const void *)cmd_geom;

      ddk113_cmd_ta_init(&cmd113_ta, src);
   }

   if (kick_pr) {
      if (!cmd_frag_pr || cmd_frag_pr_size != sizeof(struct ddk111_fwif_cmd_3d)) {
         if (cmd_frag_pr && cmd_frag_pr_size == sizeof(cmd113_pr)) {
            memcpy(&cmd113_pr, cmd_frag_pr, sizeof(cmd113_pr));
         } else {
            return vk_errorf(NULL,
                             VK_ERROR_INITIALIZATION_FAILED,
                             "RGXKickTA3D2: PR command is %u bytes, expected "
                             "%zu or %zu",
                             cmd_frag_pr_size,
                             sizeof(struct ddk111_fwif_cmd_3d),
                             sizeof(cmd113_pr));
         }
      } else {
         const struct ddk111_fwif_cmd_3d *src = (const void *)cmd_frag_pr;
         ddk113_cmd_3d_init(&cmd113_pr, src);
      }
   }

   if (kick_frag && cmd_frag_size) {
      if (cmd_frag_size != sizeof(struct ddk111_fwif_cmd_3d)) {
         if (cmd_frag && cmd_frag_size == sizeof(cmd113_frag)) {
            memcpy(&cmd113_frag, cmd_frag, sizeof(cmd113_frag));
         } else {
            return vk_errorf(NULL,
                             VK_ERROR_INITIALIZATION_FAILED,
                             "RGXKickTA3D2: 3D command is %u bytes, expected "
                             "%zu or %zu",
                             cmd_frag_size,
                             sizeof(struct ddk111_fwif_cmd_3d),
                             sizeof(cmd113_frag));
         }
      } else {
         const struct ddk111_fwif_cmd_3d *src = (const void *)cmd_frag;
         ddk113_cmd_3d_init(&cmd113_frag, src);
      }
   }

   VkResult vk_result = VK_SUCCESS;
   uint64_t *ta_fence_blocks =
      widen(client_geom_fence_sync_prim_block, client_geom_fence_count);
   uint64_t *ta_update_blocks =
      widen(client_geom_update_sync_prim_block, client_geom_update_count);
   uint64_t *frag_update_blocks =
      widen(client_frag_update_sync_prim_block, client_frag_update_count);
   uint64_t *pmrs = widen(sync_pmrs, sync_pmr_count);

   if ((client_geom_fence_count && !ta_fence_blocks) ||
       (client_geom_update_count && !ta_update_blocks) ||
       (client_frag_update_count && !frag_update_blocks) ||
       (sync_pmr_count && !pmrs)) {
      vk_result = vk_error(NULL, VK_ERROR_OUT_OF_HOST_MEMORY);
      goto out_free_113;
   }

   struct ddk113_in_rgxkickta3d2 in = {
      .hRenderContext = h64(render_ctx),
      .ui32ClientCacheOpSeqNum = 0,
      .ui32ClientTAFenceCount = client_geom_fence_count,
      .phClientTAFenceSyncPrimBlock = h64(ta_fence_blocks),
      .pui32ClientTAFenceSyncOffset = h64(client_geom_fence_sync_offset),
      .pui32ClientTAFenceValue = h64(client_geom_fence_value),
      .ui32ClientTAUpdateCount = client_geom_update_count,
      .phClientTAUpdateSyncPrimBlock = h64(ta_update_blocks),
      .pui32ClientTAUpdateSyncOffset = h64(client_geom_update_sync_offset),
      .pui32ClientTAUpdateValue = h64(client_geom_update_value),
      .ui32Client3DUpdateCount = client_frag_update_count,
      .phClient3DUpdateSyncPrimBlock = h64(frag_update_blocks),
      .pui32Client3DUpdateSyncOffset = h64(client_frag_update_sync_offset),
      .pui32Client3DUpdateValue = h64(client_frag_update_value),
      .hPRFenceUFOSyncPrimBlock = h64(pr_fence_ufo_sync_prim_block),
      .ui32FRFenceUFOSyncOffset = client_pr_fence_ufo_sync_offset,
      .ui32FRFenceValue = client_pr_fence_value,
      .hCheckFence = check_fence,
      .hUpdateTimeline = update_timeline,
      .puiUpdateFenceName = h64(update_fence_name),
      .hCheckFence3D = check_fence_frag,
      .hUpdateTimeline3D = update_timeline_frag,
      .puiUpdateFenceName3D = h64(update_fence_name_frag),
      .ui32TACmdSize = sizeof(cmd113_ta),
      .psTACmd = h64(&cmd113_ta),
      .ui323DPRCmdSize = kick_pr ? sizeof(cmd113_pr) : 0,
      .ps3DPRCmd = kick_pr ? h64(&cmd113_pr) : 0,
      .ui323DCmdSize = (kick_frag && cmd_frag_size) ? sizeof(cmd113_frag) : 0,
      .ps3DCmd = (kick_frag && cmd_frag_size) ? h64(&cmd113_frag) : 0,
      .ui32ExtJobRef = ext_job_ref,
      .bbKickTA = kick_geom,
      .bbKickPR = kick_pr,
      .bbKick3D = kick_frag,
      .bbAbort = abort,
      .ui32PDumpFlags = pdump_flags,
      .hKMHWRTDataSet = h64(hw_rt_dataset),
      .hZSBuffer = h64(zs_buffer),
      .hMSAAScratchBuffer = h64(msaa_scratch_buffer),
      .ui32SyncPMRCount = sync_pmr_count,
      .pui32SyncPMRFlags = h64(sync_pmr_flags),
      .phSyncPMRs = h64(pmrs),
      .ui32RenderTargetSize = render_target_size,
      .ui32NumberOfDrawCalls = num_draw_calls,
      .ui32NumberOfIndices = num_indices,
      .ui32NumberOfMRTs = num_mrts,
      .ui64Deadline = deadline,
   };
   struct ddk113_out_rgxkickta3d2 out = {
      .hUpdateFence = -1,
      .hUpdateFence3D = -1,
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   if (pvr_env_once("PVR_T220_DUMP_CMD")) {
      ddk113_dump_cmd("CMDTA", &cmd113_ta, sizeof(cmd113_ta));
      if (kick_pr)
         ddk113_dump_cmd("CMD3D_PR", &cmd113_pr, sizeof(cmd113_pr));
      if (kick_frag && cmd_frag_size)
         ddk113_dump_cmd("CMD3D", &cmd113_frag, sizeof(cmd113_frag));
   }

   if (pvr_env_once("PVR_T220_DRY_KICK")) {
      vk_result = vk_errorf(NULL,
                            VK_ERROR_FEATURE_NOT_PRESENT,
                            "PVR_T220_DRY_KICK=1: dumped (if PVR_T220_DUMP_CMD=1 was also set) and returning without the ioctl");
      goto out_free_113;
   }

   int result = CALL(fd,
                     PVR_SRV_BRIDGE_RGXTA3D,
                     PVR_SRV_FN_RGXTA3D_KICKTA3D2,
                     &in,
                     &out);
   if (result || out.eError != PVR_SRV_OK) {
      if (result == PVR_SRV_ERROR_RETRY || out.eError == PVR_SRV_ERROR_RETRY)
         vk_result = VK_NOT_READY;
      else
         vk_result = vk_bridge_err(VK_ERROR_OUT_OF_DEVICE_MEMORY,
                                   "PVR_SRV_BRIDGE_RGXTA3D_RGXKICKTA3D2",
                                   out);
      goto out_free_113;
   }

   *update_fence_out = out.hUpdateFence;
   *update_fence_frag_out = out.hUpdateFence3D;

out_free_113:
   free(pmrs);
   free(frag_update_blocks);
   free(ta_update_blocks);
   free(ta_fence_blocks);
   return vk_result;
#else
   VkResult vk_result = VK_SUCCESS;
   uint64_t *ta_fence_blocks =
      widen(client_geom_fence_sync_prim_block, client_geom_fence_count);
   uint64_t *ta_update_blocks =
      widen(client_geom_update_sync_prim_block, client_geom_update_count);
   uint64_t *frag_update_blocks =
      widen(client_frag_update_sync_prim_block, client_frag_update_count);
   uint64_t *pmrs = widen(sync_pmrs, sync_pmr_count);

   if ((client_geom_fence_count && !ta_fence_blocks) ||
       (client_geom_update_count && !ta_update_blocks) ||
       (client_frag_update_count && !frag_update_blocks) ||
       (sync_pmr_count && !pmrs)) {
      vk_result = vk_error(NULL, VK_ERROR_OUT_OF_HOST_MEMORY);
      goto out_free;
   }

   struct pvr_srv_ddk111_hwrt_data *hwrt = hw_rt_dataset;

   /* The v1 bridge, see pvr_srv_rgx_submit_transfer2(). */
   struct ddk111_in_rgxkickta3d in = {
      .hRenderContext = h64(render_ctx),
      .ui32ClientCacheOpSeqNum = 0,
      .ui32ServerTASyncPrims = 0,
      .ui32Server3DSyncPrims = 0,
      .ui32ClientTAFenceCount = client_geom_fence_count,
      .phClientTAFenceSyncPrimBlock = h64(ta_fence_blocks),
      .pui32ClientTAFenceSyncOffset = h64(client_geom_fence_sync_offset),
      .pui32ClientTAFenceValue = h64(client_geom_fence_value),
      .ui32ClientTAUpdateCount = client_geom_update_count,
      .phClientTAUpdateSyncPrimBlock = h64(ta_update_blocks),
      .pui32ClientTAUpdateSyncOffset = h64(client_geom_update_sync_offset),
      .pui32ClientTAUpdateValue = h64(client_geom_update_value),
      .ui32Client3DFenceCount = 0,
      .ui32Client3DUpdateCount = client_frag_update_count,
      .phClient3DUpdateSyncPrimBlock = h64(frag_update_blocks),
      .pui32Client3DUpdateSyncOffset = h64(client_frag_update_sync_offset),
      .pui32Client3DUpdateValue = h64(client_frag_update_value),
      .hPRFenceUFOSyncPrimBlock = h64(pr_fence_ufo_sync_prim_block),
      .ui32FRFenceUFOSyncOffset = client_pr_fence_ufo_sync_offset,
      .ui32FRFenceValue = client_pr_fence_value,
      .hCheckFence = check_fence,
      .hUpdateTimeline = update_timeline,
      .puiUpdateFenceName = h64(update_fence_name),
      .hCheckFence3D = check_fence_frag,
      .hUpdateTimeline3D = update_timeline_frag,
      .puiUpdateFenceName3D = h64(update_fence_name_frag),
      .ui32TACmdSize = cmd_geom_size,
      .psTACmd = h64(cmd_geom),
      .ui323DPRCmdSize = cmd_frag_pr_size,
      .ps3DPRCmd = h64(cmd_frag_pr),
      .ui323DCmdSize = cmd_frag_size,
      .ps3DCmd = h64(cmd_frag),
      .ui32ExtJobRef = ext_job_ref,
      .bbLastTAInScene = kick_geom,
      .bbKickTA = kick_geom,
      .bbKickPR = kick_pr,
      .bbKick3D = kick_frag,
      .bbAbort = abort,
      .ui32PDumpFlags = pdump_flags,
      .hRTDataCleanup = hwrt ? hwrt->cleanup_cookie : 0,
      .hZBuffer = h64(zs_buffer),
      .hSBuffer = 0,
      .hMSAAScratchBuffer = h64(msaa_scratch_buffer),
      .ui32SyncPMRCount = sync_pmr_count,
      .pui32SyncPMRFlags = h64(sync_pmr_flags),
      .phSyncPMRs = h64(pmrs),
      .ui32RenderTargetSize = render_target_size,
      .ui32NumberOfDrawCalls = num_draw_calls,
      .ui32NumberOfIndices = num_indices,
      .ui32NumberOfMRTs = num_mrts,
      .ui64Deadline = deadline,
   };
   struct ddk111_out_rgxkickta3d out = {
      .hUpdateFence = -1,
      .hUpdateFence3D = -1,
      .eError = PVR_SRV_ERROR_BRIDGE_CALL_FAILED,
   };

   int result = CALL(fd,
                     PVR_SRV_BRIDGE_RGXTA3D,
                     DDK111_BRIDGE_RGXTA3D_RGXKICKTA3D,
                     &in,
                     &out);
   if (result || out.eError != PVR_SRV_OK) {
      /* There is no 'retry' VkResult, so treat it as VK_NOT_READY instead. */
      if (result == PVR_SRV_ERROR_RETRY || out.eError == PVR_SRV_ERROR_RETRY)
         vk_result = VK_NOT_READY;
      else
         vk_result = vk_bridge_err(VK_ERROR_OUT_OF_DEVICE_MEMORY,
                                   "PVR_SRV_BRIDGE_RGXTA3D_RGXKICKTA3D",
                                   out);
      goto out_free;
   }

   *update_fence_out = out.hUpdateFence;
   *update_fence_frag_out = out.hUpdateFence3D;

out_free:
   free(pmrs);
   free(frag_update_blocks);
   free(ta_update_blocks);
   free(ta_fence_blocks);
   return vk_result;
#endif
}
