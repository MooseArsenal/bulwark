import { SignIn } from '@clerk/nextjs'
import { BulwarkMark } from '@/components/brand/BulwarkMark'
import { isClerk } from '@/lib/authMode'
import { LocalSignIn } from '@/components/auth/LocalSignIn'

/* The page ground and brand lock-up follow light/dark through the theme
   tokens. Clerk's card keeps the light paper surface in both modes (its
   colours come from ClerkProvider's `appearance` in the root layout). */
export default function SignInPage() {
  return (
    <div className="relative flex min-h-screen flex-col items-center justify-center gap-8 px-4 py-10">
      <div className="text-center">
        <div className="flex items-center justify-center gap-3 mb-2">
          <BulwarkMark size={40} />
          <span
            className="text-ink font-display"
            style={{ fontSize: '20px', fontWeight: 700, letterSpacing: '0.1em' }}
          >
            BULWARK
          </span>
        </div>
        <p className="text-ink-faint" style={{ fontSize: '12px', letterSpacing: '0.1em' }}>
          FORTIFY · DETECT · DEFEND
        </p>
      </div>
      {isClerk ? <SignIn /> : <LocalSignIn />}
    </div>
  )
}
