// AuthHunt API Client — Environment-Aware Routing
// Dev: proxied through Vite to local Express server
// Prod (Vercel): same-origin /api/* routes

function getApiUrl(functionName: string): string {
    if (import.meta.env.DEV) {
        // Dev mode: use Vite proxy → Express server on port 5000
        return `/api/${functionName}`;
    }
    // Production (Vercel): same-origin API routes
    return `/api/${functionName}`;
}

export const localApi = {
    invoke: async (functionName: string, options: { body: any }) => {
        try {
            const response = await fetch(getApiUrl(functionName), {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify(options.body),
            });

            const text = await response.text();
            let data;
            try {
                data = JSON.parse(text);
            } catch (jsonError) {
                console.error(`[API] Expected JSON but received HTML or invalid from ${functionName}:`, text.slice(0, 100));
                return { data: null, error: new Error('Server returned invalid JSON (HTML error page). Please ensure the backend server is running.') };
            }

            if (!response.ok) {
                return { data: null, error: data };
            }

            return { data, error: null };
        } catch (error) {
            console.error(`[API] Failed to invoke ${functionName}:`, error);
            return { data: null, error };
        }
    }
};
