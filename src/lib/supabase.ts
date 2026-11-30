import { createClient } from '@supabase/supabase-js';

const supabaseUrl = import.meta.env.VITE_SUPABASE_URL;
const supabaseKey = import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY;

// Supabase is optional — returns null if not configured
export const supabase = (supabaseUrl && supabaseKey)
    ? createClient(supabaseUrl, supabaseKey)
    : null;

// Helper to check if Supabase is available
export function isSupabaseConfigured(): boolean {
    return supabase !== null;
}

// Scan history persistence (optional — silently fails if Supabase not configured)
export async function saveScanHistory(scan: {
    domain: string;
    scanMode: string;
    status: string;
    validatedCount: number;
    filteredCount: number;
    sensitiveFilesCount: number;
    riskLevel: string | null;
    confidenceScore: number | null;
    durationMs: number;
    technologies: string[];
}) {
    if (!supabase) return null;

    try {
        const { data, error } = await supabase
            .from('scan_history')
            .insert([{
                domain: scan.domain,
                scan_mode: scan.scanMode,
                status: scan.status,
                validated_count: scan.validatedCount,
                filtered_count: scan.filteredCount,
                sensitive_files_count: scan.sensitiveFilesCount,
                risk_level: scan.riskLevel,
                confidence_score: scan.confidenceScore,
                duration_ms: scan.durationMs,
                technologies: scan.technologies,
                created_at: new Date().toISOString(),
            }])
            .select()
            .single();

        if (error) {
            console.warn('[Supabase] Failed to save scan history:', error.message);
            return null;
        }

        return data;
    } catch (e) {
        console.warn('[Supabase] Scan history save error:', e);
        return null;
    }
}

export async function getScanHistory(limit = 20) {
    if (!supabase) return [];

    try {
        const { data, error } = await supabase
            .from('scan_history')
            .select('*')
            .order('created_at', { ascending: false })
            .limit(limit);

        if (error) {
            console.warn('[Supabase] Failed to load scan history:', error.message);
            return [];
        }

        return data || [];
    } catch (e) {
        console.warn('[Supabase] Scan history load error:', e);
        return [];
    }
}
