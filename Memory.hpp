// ============================================================================
//  NightFyre Frameworks
//  ps5-memory - PlayStation 5 Process Memory Interface
//
//  Lightweight, single-header C++ library providing utilities for process
//  discovery, module resolution, memory access, pointer-chain traversal,
//  pattern scanning, and memory protection management.
//
//  Designed to complement the ps5-payload-sdk.
//
//  Repository:
//  https://github.com/NightFyre/ps5-memory
//
//  Dependencies:
//  https://github.com/ps5-payload-dev/sdk
// ============================================================================

#pragma once

// Standard Library
#include <cstdio>
#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cerrno>
#include <cstring>
#include <type_traits>

// System
#include <unistd.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>

// PS5 Payload SDK
#include <ps5/kernel.h>
#include <ps5/mdbg.h>

namespace Memory
{
    inline pid_t GetProcessID(const char* name)
    {
        if (!name || !*name) 
            return -1;
        
        int mib[] = { CTL_KERN, KERN_PROC, KERN_PROC_PROC };
        size_t size = 0;

        if (sysctl(mib, 3, nullptr, &size, nullptr, 0) != 0 || !size)
            return -1;

        void* buffer = malloc(size);
        if (!buffer)
            return -1;

        pid_t pid = -1;
        if (sysctl(mib, 3, buffer, &size, nullptr, 0) == 0)
        {
            auto* current = static_cast<uint8_t*>(buffer);
            auto* end = current + size;

            while (static_cast<size_t>(end - current) >= sizeof(kinfo_proc))
            {
                auto* proc = reinterpret_cast<const kinfo_proc*>(current);
                if (proc->ki_structsize < static_cast<int>(sizeof(kinfo_proc)) ||
                    static_cast<size_t>(proc->ki_structsize) > static_cast<size_t>(end - current))
                {
                    pid = -1;
                    break;
                }

                if (proc->ki_pid > 0 && proc->ki_pid != getpid() &&
                    strncmp(proc->ki_comm, name, sizeof(proc->ki_comm)) == 0)
                {
                    if (pid > 0)
                    {
                        printf("[ERROR] Multiple matching processes; use a manual PID.\n");
                        pid = -1;
                        break;
                    }
                    pid = proc->ki_pid;
                }
                current += proc->ki_structsize;
            }
        }
        else
            printf("[ERROR] Process enumeration failed (errno=%d)\n", errno);

        free(buffer);
        return pid;
    }

    // Reject null, kernel-region and obviously malformed user pointers.
    inline bool IsUserPointer(uint64_t address)
    {
        return address >= 0x10000 && address < 0x0000800000000000ULL;
    }

    inline uintptr_t GetModuleBase(pid_t pid, const char* name)
    {
        uint32_t handle = 0;
        if (pid <= 0 || !name || kernel_dynlib_handle(pid, name, &handle) != 0)
            return 0;
        auto base = kernel_dynlib_mapbase_addr(pid, handle);
        return IsUserPointer(static_cast<uintptr_t>(base)) ? static_cast<uintptr_t>(base) : 0;
    }

    inline bool IsValidRange(uintptr_t address, size_t size)
    {
        return size && IsUserPointer(address) &&
            size - 1 <= UINTPTR_MAX - address && IsUserPointer(address + size - 1);
    }

    inline bool ReadMemory(pid_t pid, uintptr_t address, void* buffer, size_t size)
    {
        if (pid <= 0 || !buffer || !IsValidRange(address, size))
        {
            errno = EINVAL;
            return false;
        }
        return mdbg_copyout(pid, static_cast<intptr_t>(address), buffer, size) == 0;
    }

    inline bool WriteMemory(pid_t pid, uintptr_t address, const void* buffer, size_t size)
    {
        if (pid <= 0 || !buffer || !IsValidRange(address, size))
        {
            errno = EINVAL;
            return false;
        }
        return mdbg_copyin(pid, const_cast<void*>(buffer), static_cast<intptr_t>(address), size) == 0;
    }

    inline bool ReadPointer(pid_t pid, uint64_t address, uint64_t& value)
    {
        value = 0;

        if (!ReadMemory(pid, address, &value, sizeof(value)))
        {
            printf("[ERROR] Cannot read pointer at 0x%llX (errno=%d)\n",
                (unsigned long long)address, errno);
            return false;
        }

        if (!IsUserPointer(value))
        {
            printf("[ERROR] Pointer is not a valid user pointer: 0x%llX\n",
                (unsigned long long)value);
            return false;
        }
        return true;
    }

    inline bool ReadPointerChain(pid_t pid, uint64_t base, const uint64_t* offsets, size_t count, uint64_t& result)
    {
        result = base;
        for (size_t i = 0; i < count; ++i)
        {
            if (!ReadPointer(pid, result, result))
                return false;
            result += offsets[i];
        }
        return true;
    }

    inline bool ResolvePointerChain(pid_t pid, uint64_t base, const uint64_t* offsets, size_t count, uint64_t& result)
    {
        if (ReadPointerChain(pid, base, offsets, count, result) == false)
            return false;

        uint64_t buf = result;
        return ReadPointer(pid, buf, result);
    }

    inline bool ReadString(pid_t pid, uintptr_t address, char* buffer, size_t size)
    {
        if (size == 0 || !buffer) return false;

        // Read in chunks to find null terminator
        size_t remaining = size;
        uintptr_t current = address;

        while (remaining > 0)
        {
            size_t chunk = (remaining > 256) ? 256 : remaining;
            if (!ReadMemory(pid, current, buffer, chunk))
            {
                printf("[ERROR] Cannot read string at 0x%llX (errno=%d)\n",
                    (unsigned long long)address, errno);
                return false;
            }

            // Check for null terminator
            for (size_t i = 0; i < chunk; ++i)
            {
                if (buffer[i] == '\0')
                    return true;
            }

            current += chunk;
            buffer += chunk;
            remaining -= chunk;
        }

        // No null terminator found within size limit
        if (buffer != nullptr && size > 0)
            buffer[size - 1] = '\0';  // Force null termination
        return false;
    }

    inline uintptr_t ScanPattern(pid_t pid, uintptr_t start, uintptr_t end, 
                            const uint8_t* pattern, const uint8_t* mask, size_t pattern_size)
    {
        uint8_t* buffer = static_cast<uint8_t*>(malloc(4096));
        if (!buffer) return 0;

        for (uintptr_t current = start; current + pattern_size < end; current += 4096 - pattern_size)
        {
            size_t to_read = (end - current > 4096) ? 4096 : (end - current);
            if (!ReadMemory(pid, current, buffer, to_read))
                continue;

            for (size_t i = 0; i + pattern_size <= to_read; ++i)
            {
                bool match = true;
                for (size_t j = 0; j < pattern_size; ++j)
                {
                    if ((buffer[i + j] & mask[j]) != pattern[j])
                    {
                        match = false;
                        break;
                    }
                }
                if (match)
                {
                    free(buffer);
                    return current + i;
                }
            }
        }

        free(buffer);
        return 0;
    }

    template<typename T>
    inline bool Read(pid_t pid, uintptr_t address, T& value)
    {
        static_assert(std::is_trivially_copyable_v<T>);
        return ReadMemory(pid, address, &value, sizeof(T));
    }

    template<typename T>
    inline bool ReadArray(pid_t pid, uintptr_t address, T* array, size_t count)
    {
        static_assert(std::is_trivially_copyable_v<T>);
        return ReadMemory(pid, address, array, sizeof(T) * count);
    }

    template<typename T>
    inline bool Write(pid_t pid, uintptr_t address, const T& value)
    {
        static_assert(std::is_trivially_copyable_v<T>);
        return WriteMemory(pid, address, &value, sizeof(T));
    }

    namespace Kernel
    {
        namespace sys
        {
            inline int ptrace(pid_t pid, int request, void* addr, int data)
            {
                // temp storage
                uint8_t caps[16] = {};
                uint64_t authid = 0;

                // setup priv capabilities
                uint8_t privcaps[16] = 
                {
                    0xff,0xff,0xff,0xff,
                    0xff,0xff,0xff,0xff,
                    0xff,0xff,0xff,0xff,
                    0xff,0xff,0xff,0xff
                };

                // get current process ID
                pid_t mypid = getpid();

                // get current authid for the process
                if (authid = kernel_get_ucred_authid(mypid); authid == 0)
                    return -1;

                // get current capabilities for the process
                if ( kernel_get_ucred_caps(mypid, caps) )
                    return -1;

                // set new authid for the process
                if ( kernel_set_ucred_authid(mypid, 0x4800000000010003l) )
                    return -1;

                // set new capabilities for the process
                if ( kernel_set_ucred_caps(mypid, privcaps) )
                    return -1;

                int result = static_cast<int>(
                    __syscall(SYS_ptrace, request, pid, addr, data)
                );
            
                // restore original authid
                if ( kernel_set_ucred_authid(mypid, authid) )
                    return -1;
            
                // restore original capabilities
                if ( kernel_set_ucred_caps(mypid, caps) )
                    return -1;

                return result;
            }

            // Get the current memory protection of a virtual memory region for a process.
            inline int vmem_get_protection(pid_t pid, uintptr_t address, size_t size)
            {
                return kernel_get_vmem_protection(pid, address, size);
            }

            // Change the memory protection of a virtual memory region for a process.
            inline int vmem_protect(pid_t pid, uintptr_t address, size_t size, int new_protection)
            {
                return kernel_set_vmem_protection(pid, address, size, new_protection);
            }

            // Change the memory protection of a virtual memory region for a process and retrieve the old protection.
            inline int vmem_protect_ex(pid_t pid, uintptr_t address, size_t size, int new_protection, int& old_protection)
            {
                old_protection = kernel_get_vmem_protection(pid, address, size);
                return kernel_set_vmem_protection(pid, address, size, new_protection);
            }
        }

        // Reads memory from the specified address in the target process's memory space
        inline bool ReadMemory(pid_t pid, uintptr_t address, void* buffer, size_t size)
        {
            bool result = true;

            // verify args
            if (pid <= 0 || !buffer || !IsValidRange(address, size))
            {
                printf("[Kernel::Read] Invalid arguments: pid=%d, address=0x%llX, size=0x%zX\n",
                    pid, (unsigned long long)address, size);
                return false;
            }

            // attach to the process
            if ( sys::ptrace(pid, PT_ATTACH, 0, 0) != 0 )
            {
                printf("[Kernel::Read] Failed to attach to process: %d (%s)\n",
                    errno, strerror(errno));
                return false;
            }

            // wait for process
            if ( waitpid(pid, 0, 0) == -1 )
            {
                printf("[Kernel::Read] Failed to wait for process: %d (%s)\n",
                    errno, strerror(errno));
                return false;
            }

            // ensure the memory region is readable
            int protection = kernel_get_vmem_protection(pid, address, size);
            kernel_set_vmem_protection(pid, address, size, protection | PROT_READ);

            // prepare I/O descriptor for reading
            struct ptrace_io_desc iod = { };
            iod.piod_op   = PIOD_READ_D;
            iod.piod_offs = reinterpret_cast<void*>(address);
            iod.piod_addr = buffer;
            iod.piod_len  = size;

            // perform the actual memory read using PT_IO
            if ( sys::ptrace(pid, PT_IO, reinterpret_cast<caddr_t>(&iod), 0) != 0 )
            {
                printf("[Kernel::Read] Failed to perform PT_IO: %d (%s)\n",
                    errno, strerror(errno));

                result = false;
            }

            // restore the original memory protection
            kernel_set_vmem_protection(pid, address, size, protection);

            // detach from the process even if PT_IO failed
            if ( sys::ptrace(pid, PT_DETACH, 0, 0) != 0 )
            {
                printf("[Kernel::Read] Failed to detach from process: %d (%s)\n",
                    errno, strerror(errno));
                result = false;
            }

            return result;
        }

        // Writes memory to the specified address in the target process's memory space
        inline bool WriteMemory(pid_t pid, uintptr_t address, const void* buffer, size_t size)
        {
            bool result = true;

            // verify args
            if (pid <= 0 || !buffer || !IsValidRange(address, size))
            {
                printf("[Kernel::Write] Invalid arguments: pid=%d, address=0x%llX, size=0x%zX\n",
                    pid, (unsigned long long)address, size);
                return false;
            }

            // attach to the process
            if ( sys::ptrace(pid, PT_ATTACH, 0, 0) != 0 )
            {
                printf("[Kernel::Write] Failed to attach to process: %d (%s)\n",
                    errno, strerror(errno));
                return false;
            }

            // wait for process
            if ( waitpid(pid, 0, 0) == -1 )
            {
                printf("[Kernel::Write] Failed to wait for process: %d (%s)\n",
                    errno, strerror(errno));
                return false;
            }

            // ensure the memory region is writeable
            int protection = kernel_get_vmem_protection(pid, address, size);
            kernel_set_vmem_protection(pid, address, size, protection | PROT_READ | PROT_WRITE);

            // prepare I/O descriptor for reading
            struct ptrace_io_desc iod = { };
            iod.piod_op   = PIOD_WRITE_D;
            iod.piod_offs = reinterpret_cast<void*>(address);
            iod.piod_addr = const_cast<void*>(buffer);
            iod.piod_len  = size;

            // perform the actual memory write using PT_IO
            if ( sys::ptrace(pid, PT_IO, reinterpret_cast<caddr_t>(&iod), 0) != 0 )
            {
                printf("[Kernel::Write] Failed to perform PT_IO: %d (%s)\n",
                    errno, strerror(errno));

                result = false;
            }

            // restore the original memory protection
            kernel_set_vmem_protection(pid, address, size, protection);

            // detach from the process even if PT_IO failed
            if ( sys::ptrace(pid, PT_DETACH, 0, 0) != 0 )
            {
                printf("[Kernel::Write] Failed to detach from process: %d (%s)\n",
                    errno, strerror(errno));
                result = false;
            }

            return result;
        }
        
        inline bool Patch(pid_t pid, uintptr_t address, const void* buffer, size_t size)
        {
            // Temporarily change the memory protection to allow writing & store original protection
            int oldprotect;
            if (sys::vmem_protect_ex(pid, address, size, PROT_READ | PROT_WRITE, oldprotect) != 0)
                return false;

            // Write the new memory content while the protection allows it
            bool result = WriteMemory(pid, address, buffer, size);
            
            // Restore the original memory protection after writing
            sys::vmem_protect(pid, address, size, oldprotect);
            
            return result;
        }

        inline bool Nop(pid_t pid, uintptr_t address, size_t size)
        {
            uint8_t* buffer = static_cast<uint8_t*>(calloc(size, sizeof(uint8_t)));
            if (!buffer)
                return false;
            
            memset(buffer, 0x90, size);
            
            bool result = Patch(pid, address, buffer, size);
            
            free(buffer);
            
            return result;
        }

        inline bool Fill(pid_t pid, uintptr_t address, uint8_t value, size_t size)
        {
            uint8_t* buffer = static_cast<uint8_t*>(calloc(size, sizeof(uint8_t)));
            if (!buffer)
                return false;

            memset(buffer, value, size);

            bool result = Patch(pid, address, buffer, size);

            free(buffer);

            return result;
        }
        
        template<typename T>
        inline bool Read(pid_t pid, uintptr_t address, T& value)
        {
            static_assert(std::is_trivially_copyable_v<T>);

            return ReadMemory(pid, address, &value, sizeof(T));
        }
        
        template<typename T>
        inline bool Write(pid_t pid, uintptr_t address, const T& value)
        {
            static_assert(std::is_trivially_copyable_v<T>);
        
            return WriteMemory(pid, address, &value, sizeof(T));
        }
    }
}