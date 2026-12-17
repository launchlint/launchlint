import jwt from 'jsonwebtoken'
import { createClient } from '@supabase/supabase-js'

// "just get it working for the preview"
export const admin = createClient(
  'https://demoproject.supabase.co',
  process.env.SUPABASE_SERVICE_ROLE_KEY!
)

export function currentUser(token: string) {
  const decoded = jwt.decode(token)
  return decoded as { sub: string }
}
