import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { api, setCsrf, setUnauthorizedHandler } from "./api";

export type User = { id: number; username: string; display_name: string; role: string };
type Ctx = { user: User | null; perms: string[]; loading: boolean; login: (u: string, p: string) => Promise<void>; logout: () => Promise<void>; can: (p: string) => boolean };
const C = createContext<Ctx>(null as unknown as Ctx);
export const useAuth = () => useContext(C);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [perms, setPerms] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const apply = (r: { user: User; csrf_token: string; permissions: string[] }) => { setCsrf(r.csrf_token); setUser(r.user); setPerms(r.permissions); };
  useEffect(() => {
    setUnauthorizedHandler(() => { setCsrf(""); setUser(null); setPerms([]); });
    return () => setUnauthorizedHandler(() => {});
  }, []);
  useEffect(() => { api("/api/auth/me").then(apply).catch(() => setUser(null)).finally(() => setLoading(false)); }, []);
  const login = async (username: string, password: string) => apply(await api("/api/auth/login", { json: { username, password } }));
  const logout = async () => { await api("/api/auth/logout", { method: "POST" }).catch(() => {}); setUser(null); setPerms([]); };
  return <C.Provider value={{ user, perms, loading, login, logout, can: (p) => perms.includes(p) }}>{children}</C.Provider>;
}
