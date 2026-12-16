export interface AuthSession {
  accessToken: string;
  refreshToken: string;
  role: string;
  user: {
    id: string;
    email: string;
    full_name: string;
    mfa_enabled: boolean;
  };
  organization: {
    id: string;
    name: string;
    slug: string;
  };
}
