import { create } from 'zustand';
import { persist } from 'zustand/middleware';

export type ThemePalette = 'windows' | 'apple' | 'monochrome';

interface SettingsState {
    concurrency: number;
    protocol: 'HTTPS + HTTP' | 'HTTPS Only' | 'HTTP Only';
    wafDetection: boolean;
    themePalette: ThemePalette;
    transparencyEffects: boolean;
    // AI Provider API Keys
    geminiApiKey: string;
    groqApiKey: string;
    nvidiaApiKey: string;
    // Legacy alias
    apiKey: string;
    setConcurrency: (c: number) => void;
    setProtocol: (p: 'HTTPS + HTTP' | 'HTTPS Only' | 'HTTP Only') => void;
    setWafDetection: (w: boolean) => void;
    setThemePalette: (p: ThemePalette) => void;
    setTransparencyEffects: (t: boolean) => void;
    setGeminiApiKey: (k: string) => void;
    setGroqApiKey: (k: string) => void;
    setNvidiaApiKey: (k: string) => void;
    setApiKey: (k: string) => void;
}

export const useSettingsStore = create<SettingsState>()(
    persist(
        (set) => ({
            concurrency: 5,
            protocol: 'HTTPS + HTTP',
            wafDetection: true,
            themePalette: 'windows',
            transparencyEffects: true,
            geminiApiKey: '',
            groqApiKey: '',
            nvidiaApiKey: '',
            apiKey: '',
            setConcurrency: (concurrency) => set({ concurrency }),
            setProtocol: (protocol) => set({ protocol }),
            setWafDetection: (wafDetection) => set({ wafDetection }),
            setThemePalette: (themePalette) => set({ themePalette }),
            setTransparencyEffects: (transparencyEffects) => set({ transparencyEffects }),
            setGeminiApiKey: (geminiApiKey) => set({ geminiApiKey }),
            setGroqApiKey: (groqApiKey) => set({ groqApiKey }),
            setNvidiaApiKey: (nvidiaApiKey) => set({ nvidiaApiKey, apiKey: nvidiaApiKey }),
            setApiKey: (apiKey) => set({ apiKey, nvidiaApiKey: apiKey }),
        }),
        {
            name: 'authhunt-settings',
        }
    )
);
