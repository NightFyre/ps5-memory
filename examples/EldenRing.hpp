// ============================================================================
//  NightFyre Frameworks
//  ps5-memory - Elden Ring Example
//
//  Title ID:      PPSA04609
//  Game Version:  01.17.00
//  Executable:    eboot.bin
//
//  Demonstrates process discovery, module resolution, pointer-chain
//  traversal, and typed memory reads using ps5-memory.
//
//  Repository:
//  https://github.com/NightFyre/ps5-memory
//
//  Dependencies:
//  - ps5-payload-sdk
//    https://github.com/ps5-payload-dev/sdk
//
//  - EldenRing_PS5.h
//    https://github.com/NightFyre/EldenRing-SDK/blob/main/SDK/PS5/EldenRing_PS5.h
// ============================================================================

#pragma once

// Standard Library
#include <cstdio>
#include <cstdint>
#include <cstddef>
#include <cerrno>

// System
#include <unistd.h>

// PS5 Payload SDK
#include <ps5/kernel.h>


// NightFyre PS5 SDK Components
#include "Memory.hpp"
#include "EldenRing_PS5.h"  //  

namespace
{
    bool ReadPlayerGameData(pid_t pid, uintptr_t base)
    {
        // not really needed , but i created ResolvePointerChain after the fact and im lazy
        const uint64_t offsets[] =
        {
            offsetof(ER::GameDataManager, pCSPlayerGameData)
        };

        uint64_t playerData = 0;
        if (!Memory::ResolvePointerChain(
                pid,
                base + ER::Offsets::GGameDataMan,
                offsets,
                sizeof(offsets) / sizeof(offsets[0]),
                playerData))
            return false;

        // read the struct
        ER::CSPlayerGameData data = {};
        if (!Memory::Read(pid, playerData, data))
        {
            printf("[ERROR] Cannot read CSPlayerGameData (errno=%d)\n", errno);
            return false;
        }

        // print
        printf("CSPlayerGameData: 0x%llX\n", (unsigned long long)playerData);
        printf("Vigor: %d\n", data.Vigor);
        printf("Mind: %d\n", data.Mind);
        printf("Endurance: %d\n", data.Endurance);
        printf("Strength: %d\n", data.Strength);
        printf("Dexterity: %d\n", data.Dexterity);
        printf("Intelligence: %d\n", data.Intelligence);
        printf("Faith: %d\n", data.Faith);
        printf("Arcane: %d\n", data.Arcane);
        printf("Level: %d\n", data.Level);
        printf("Runes: %d\n", data.Runes);
        printf("TotalRunes: %d\n\n", data.TotalRunes);

        return true;
    }

    bool ReadCharacterData(pid_t pid, uintptr_t base)
    {
        const uint64_t offsets[] =
        {
            offsetof(ER::WorldCharacterManager, pPlayer),
            offsetof(ER::PlayerInstance, pCharModules),
            offsetof(ER::CharacterModules, pCharData)
        };

        uint64_t charData = 0;
        if (!Memory::ResolvePointerChain(
                pid,
                base + ER::Offsets::GWorldCharMan,
                offsets,
                sizeof(offsets) / sizeof(offsets[0]),
                charData))
            return false;
        
        // read the struct
        ER::CSCharData data = {};
        if (!Memory::Read(pid, charData, data))
        {
            printf("[ERROR] Cannot read CSCharData (errno=%d)\n", errno);
            return false;
        }

        // print
        printf("CSCharData: 0x%llX\n", (unsigned long long)charData);
        printf("Health:  %d / %d\n", data.CurrentHealth, data.MaxHealth);
        printf("Mana:    %d / %d\n", data.CurrentMana,   data.MaxMana);
        printf("Stamina: %d / %d\n\n", data.CurrentStamina, data.MaxStamina);

        return true;
    }

    int MemoryUnitTest(pid_t gamePid)
    {        
        // validate process
        if (gamePid <= 0 || gamePid == getpid())
        {
            printf("[ERROR] Could not resolve a unique game PID.\n");
            return 1;
        }

        // resolve image base
        uintptr_t base = Memory::GetModuleBase(gamePid, "eboot.bin");
        if (!base)
        {
            printf("[WARN] Module lookup failed; using configured image base.\n");
            return 1;
        }

        printf("Game PID: %d\n", gamePid);
        printf("Image base: 0x%llX\n", (unsigned long long)base);

        // execute tests
        bool gameDataOK = ReadPlayerGameData(gamePid, base);
        bool characterOK = ReadCharacterData(gamePid, base);

        // Report results
        printf("GameData:  %s\n", gameDataOK ? "OK" : "FAILED");
        printf("Character: %s\n", characterOK ? "OK" : "FAILED");

        return (gameDataOK && characterOK) ? 0 : 1;
    }
}

int main()
{
    printf("NightFyre PS5 SDK - Elden Ring Unit Test\n");
    printf("------------------------------------------\n");
    printf("Firmware: 0x%08X\n", kernel_get_fw_version());
    printf("Payload PID: %d\n", getpid());

    pid_t gamePid = Memory::GetProcessID("eboot.bin");
    if (gamePid <= 0)
        return -1;
    
    return MemoryUnitTest(gamePid);
}