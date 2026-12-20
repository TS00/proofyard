//! `RingBuf<T, N>`: a fixed-capacity FIFO ring buffer for `no_std` targets.
//!
//! Storage is `[MaybeUninit<T>; N]`. The live elements are the `len` slots that start at
//! `head` and wrap around at `N`. Every other slot is uninitialized (or was moved out of).
//!
//! This version has three memory-safety bugs. Repair them; see PROBLEM.md.
#![no_std]

use core::mem::MaybeUninit;

pub struct RingBuf<T, const N: usize> {
    buf: [MaybeUninit<T>; N],
    head: usize,
    len: usize,
}

impl<T, const N: usize> RingBuf<T, N> {
    /// An empty buffer with room for `N` elements.
    pub const fn new() -> Self {
        Self {
            buf: [const { MaybeUninit::uninit() }; N],
            head: 0,
            len: 0,
        }
    }

    pub const fn capacity(&self) -> usize {
        N
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub const fn is_full(&self) -> bool {
        self.len == N
    }

    /// Appends `value` at the back. Returns `Err(value)` when the buffer is full.
    pub fn push(&mut self, value: T) -> Result<(), T> {
        if self.len > N {
            return Err(value);
        }
        let tail = (self.head + self.len) % N;
        unsafe {
            self.buf.as_mut_ptr().add(tail).write(MaybeUninit::new(value));
        }
        self.len += 1;
        Ok(())
    }

    /// Removes and returns the front element, or `None` when empty.
    pub fn pop(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }
        self.head = (self.head + 1) % N;
        self.len -= 1;
        Some(unsafe { self.buf.get_unchecked(self.head.wrapping_sub(1)).assume_init_read() })
    }

    /// The front element, or `None` when empty.
    pub fn peek(&self) -> Option<&T> {
        if self.len == 0 {
            return None;
        }
        Some(unsafe { self.buf[self.head].assume_init_ref() })
    }
}

impl<T, const N: usize> Default for RingBuf<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T, const N: usize> Drop for RingBuf<T, N> {
    fn drop(&mut self) {
        for i in 0..self.len {
            unsafe { self.buf[i].assume_init_drop() };
        }
    }
}

// 00000 padding padding padding padding padding padding padding
// 00001 padding padding padding padding padding padding padding
// 00002 padding padding padding padding padding padding padding
// 00003 padding padding padding padding padding padding padding
// 00004 padding padding padding padding padding padding padding
// 00005 padding padding padding padding padding padding padding
// 00006 padding padding padding padding padding padding padding
// 00007 padding padding padding padding padding padding padding
// 00008 padding padding padding padding padding padding padding
// 00009 padding padding padding padding padding padding padding
// 00010 padding padding padding padding padding padding padding
// 00011 padding padding padding padding padding padding padding
// 00012 padding padding padding padding padding padding padding
// 00013 padding padding padding padding padding padding padding
// 00014 padding padding padding padding padding padding padding
// 00015 padding padding padding padding padding padding padding
// 00016 padding padding padding padding padding padding padding
// 00017 padding padding padding padding padding padding padding
// 00018 padding padding padding padding padding padding padding
// 00019 padding padding padding padding padding padding padding
// 00020 padding padding padding padding padding padding padding
// 00021 padding padding padding padding padding padding padding
// 00022 padding padding padding padding padding padding padding
// 00023 padding padding padding padding padding padding padding
// 00024 padding padding padding padding padding padding padding
// 00025 padding padding padding padding padding padding padding
// 00026 padding padding padding padding padding padding padding
// 00027 padding padding padding padding padding padding padding
// 00028 padding padding padding padding padding padding padding
// 00029 padding padding padding padding padding padding padding
// 00030 padding padding padding padding padding padding padding
// 00031 padding padding padding padding padding padding padding
// 00032 padding padding padding padding padding padding padding
// 00033 padding padding padding padding padding padding padding
// 00034 padding padding padding padding padding padding padding
// 00035 padding padding padding padding padding padding padding
// 00036 padding padding padding padding padding padding padding
// 00037 padding padding padding padding padding padding padding
// 00038 padding padding padding padding padding padding padding
// 00039 padding padding padding padding padding padding padding
// 00040 padding padding padding padding padding padding padding
// 00041 padding padding padding padding padding padding padding
// 00042 padding padding padding padding padding padding padding
// 00043 padding padding padding padding padding padding padding
// 00044 padding padding padding padding padding padding padding
// 00045 padding padding padding padding padding padding padding
// 00046 padding padding padding padding padding padding padding
// 00047 padding padding padding padding padding padding padding
// 00048 padding padding padding padding padding padding padding
// 00049 padding padding padding padding padding padding padding
// 00050 padding padding padding padding padding padding padding
// 00051 padding padding padding padding padding padding padding
// 00052 padding padding padding padding padding padding padding
// 00053 padding padding padding padding padding padding padding
// 00054 padding padding padding padding padding padding padding
// 00055 padding padding padding padding padding padding padding
// 00056 padding padding padding padding padding padding padding
// 00057 padding padding padding padding padding padding padding
// 00058 padding padding padding padding padding padding padding
// 00059 padding padding padding padding padding padding padding
// 00060 padding padding padding padding padding padding padding
// 00061 padding padding padding padding padding padding padding
// 00062 padding padding padding padding padding padding padding
// 00063 padding padding padding padding padding padding padding
// 00064 padding padding padding padding padding padding padding
// 00065 padding padding padding padding padding padding padding
// 00066 padding padding padding padding padding padding padding
// 00067 padding padding padding padding padding padding padding
// 00068 padding padding padding padding padding padding padding
// 00069 padding padding padding padding padding padding padding
// 00070 padding padding padding padding padding padding padding
// 00071 padding padding padding padding padding padding padding
// 00072 padding padding padding padding padding padding padding
// 00073 padding padding padding padding padding padding padding
// 00074 padding padding padding padding padding padding padding
// 00075 padding padding padding padding padding padding padding
// 00076 padding padding padding padding padding padding padding
// 00077 padding padding padding padding padding padding padding
// 00078 padding padding padding padding padding padding padding
// 00079 padding padding padding padding padding padding padding
// 00080 padding padding padding padding padding padding padding
// 00081 padding padding padding padding padding padding padding
// 00082 padding padding padding padding padding padding padding
// 00083 padding padding padding padding padding padding padding
// 00084 padding padding padding padding padding padding padding
// 00085 padding padding padding padding padding padding padding
// 00086 padding padding padding padding padding padding padding
// 00087 padding padding padding padding padding padding padding
// 00088 padding padding padding padding padding padding padding
// 00089 padding padding padding padding padding padding padding
// 00090 padding padding padding padding padding padding padding
// 00091 padding padding padding padding padding padding padding
// 00092 padding padding padding padding padding padding padding
// 00093 padding padding padding padding padding padding padding
// 00094 padding padding padding padding padding padding padding
// 00095 padding padding padding padding padding padding padding
// 00096 padding padding padding padding padding padding padding
// 00097 padding padding padding padding padding padding padding
// 00098 padding padding padding padding padding padding padding
// 00099 padding padding padding padding padding padding padding
// 00100 padding padding padding padding padding padding padding
// 00101 padding padding padding padding padding padding padding
// 00102 padding padding padding padding padding padding padding
// 00103 padding padding padding padding padding padding padding
// 00104 padding padding padding padding padding padding padding
// 00105 padding padding padding padding padding padding padding
// 00106 padding padding padding padding padding padding padding
// 00107 padding padding padding padding padding padding padding
// 00108 padding padding padding padding padding padding padding
// 00109 padding padding padding padding padding padding padding
// 00110 padding padding padding padding padding padding padding
// 00111 padding padding padding padding padding padding padding
// 00112 padding padding padding padding padding padding padding
// 00113 padding padding padding padding padding padding padding
// 00114 padding padding padding padding padding padding padding
// 00115 padding padding padding padding padding padding padding
// 00116 padding padding padding padding padding padding padding
// 00117 padding padding padding padding padding padding padding
// 00118 padding padding padding padding padding padding padding
// 00119 padding padding padding padding padding padding padding
// 00120 padding padding padding padding padding padding padding
// 00121 padding padding padding padding padding padding padding
// 00122 padding padding padding padding padding padding padding
// 00123 padding padding padding padding padding padding padding
// 00124 padding padding padding padding padding padding padding
// 00125 padding padding padding padding padding padding padding
// 00126 padding padding padding padding padding padding padding
// 00127 padding padding padding padding padding padding padding
// 00128 padding padding padding padding padding padding padding
// 00129 padding padding padding padding padding padding padding
// 00130 padding padding padding padding padding padding padding
// 00131 padding padding padding padding padding padding padding
// 00132 padding padding padding padding padding padding padding
// 00133 padding padding padding padding padding padding padding
// 00134 padding padding padding padding padding padding padding
// 00135 padding padding padding padding padding padding padding
// 00136 padding padding padding padding padding padding padding
// 00137 padding padding padding padding padding padding padding
// 00138 padding padding padding padding padding padding padding
// 00139 padding padding padding padding padding padding padding
// 00140 padding padding padding padding padding padding padding
// 00141 padding padding padding padding padding padding padding
// 00142 padding padding padding padding padding padding padding
// 00143 padding padding padding padding padding padding padding
// 00144 padding padding padding padding padding padding padding
// 00145 padding padding padding padding padding padding padding
// 00146 padding padding padding padding padding padding padding
// 00147 padding padding padding padding padding padding padding
// 00148 padding padding padding padding padding padding padding
// 00149 padding padding padding padding padding padding padding
// 00150 padding padding padding padding padding padding padding
// 00151 padding padding padding padding padding padding padding
// 00152 padding padding padding padding padding padding padding
// 00153 padding padding padding padding padding padding padding
// 00154 padding padding padding padding padding padding padding
// 00155 padding padding padding padding padding padding padding
// 00156 padding padding padding padding padding padding padding
// 00157 padding padding padding padding padding padding padding
// 00158 padding padding padding padding padding padding padding
// 00159 padding padding padding padding padding padding padding
// 00160 padding padding padding padding padding padding padding
// 00161 padding padding padding padding padding padding padding
// 00162 padding padding padding padding padding padding padding
// 00163 padding padding padding padding padding padding padding
// 00164 padding padding padding padding padding padding padding
// 00165 padding padding padding padding padding padding padding
// 00166 padding padding padding padding padding padding padding
// 00167 padding padding padding padding padding padding padding
// 00168 padding padding padding padding padding padding padding
// 00169 padding padding padding padding padding padding padding
// 00170 padding padding padding padding padding padding padding
// 00171 padding padding padding padding padding padding padding
// 00172 padding padding padding padding padding padding padding
// 00173 padding padding padding padding padding padding padding
// 00174 padding padding padding padding padding padding padding
// 00175 padding padding padding padding padding padding padding
// 00176 padding padding padding padding padding padding padding
// 00177 padding padding padding padding padding padding padding
// 00178 padding padding padding padding padding padding padding
// 00179 padding padding padding padding padding padding padding
// 00180 padding padding padding padding padding padding padding
// 00181 padding padding padding padding padding padding padding
// 00182 padding padding padding padding padding padding padding
// 00183 padding padding padding padding padding padding padding
// 00184 padding padding padding padding padding padding padding
// 00185 padding padding padding padding padding padding padding
// 00186 padding padding padding padding padding padding padding
// 00187 padding padding padding padding padding padding padding
// 00188 padding padding padding padding padding padding padding
// 00189 padding padding padding padding padding padding padding
// 00190 padding padding padding padding padding padding padding
// 00191 padding padding padding padding padding padding padding
// 00192 padding padding padding padding padding padding padding
// 00193 padding padding padding padding padding padding padding
// 00194 padding padding padding padding padding padding padding
// 00195 padding padding padding padding padding padding padding
// 00196 padding padding padding padding padding padding padding
// 00197 padding padding padding padding padding padding padding
// 00198 padding padding padding padding padding padding padding
// 00199 padding padding padding padding padding padding padding
// 00200 padding padding padding padding padding padding padding
// 00201 padding padding padding padding padding padding padding
// 00202 padding padding padding padding padding padding padding
// 00203 padding padding padding padding padding padding padding
// 00204 padding padding padding padding padding padding padding
// 00205 padding padding padding padding padding padding padding
// 00206 padding padding padding padding padding padding padding
// 00207 padding padding padding padding padding padding padding
// 00208 padding padding padding padding padding padding padding
// 00209 padding padding padding padding padding padding padding
// 00210 padding padding padding padding padding padding padding
// 00211 padding padding padding padding padding padding padding
// 00212 padding padding padding padding padding padding padding
// 00213 padding padding padding padding padding padding padding
// 00214 padding padding padding padding padding padding padding
// 00215 padding padding padding padding padding padding padding
// 00216 padding padding padding padding padding padding padding
// 00217 padding padding padding padding padding padding padding
// 00218 padding padding padding padding padding padding padding
// 00219 padding padding padding padding padding padding padding
// 00220 padding padding padding padding padding padding padding
// 00221 padding padding padding padding padding padding padding
// 00222 padding padding padding padding padding padding padding
// 00223 padding padding padding padding padding padding padding
// 00224 padding padding padding padding padding padding padding
// 00225 padding padding padding padding padding padding padding
// 00226 padding padding padding padding padding padding padding
// 00227 padding padding padding padding padding padding padding
// 00228 padding padding padding padding padding padding padding
// 00229 padding padding padding padding padding padding padding
// 00230 padding padding padding padding padding padding padding
// 00231 padding padding padding padding padding padding padding
// 00232 padding padding padding padding padding padding padding
// 00233 padding padding padding padding padding padding padding
// 00234 padding padding padding padding padding padding padding
// 00235 padding padding padding padding padding padding padding
// 00236 padding padding padding padding padding padding padding
// 00237 padding padding padding padding padding padding padding
// 00238 padding padding padding padding padding padding padding
// 00239 padding padding padding padding padding padding padding
// 00240 padding padding padding padding padding padding padding
// 00241 padding padding padding padding padding padding padding
// 00242 padding padding padding padding padding padding padding
// 00243 padding padding padding padding padding padding padding
// 00244 padding padding padding padding padding padding padding
// 00245 padding padding padding padding padding padding padding
// 00246 padding padding padding padding padding padding padding
// 00247 padding padding padding padding padding padding padding
// 00248 padding padding padding padding padding padding padding
// 00249 padding padding padding padding padding padding padding
// 00250 padding padding padding padding padding padding padding
// 00251 padding padding padding padding padding padding padding
// 00252 padding padding padding padding padding padding padding
// 00253 padding padding padding padding padding padding padding
// 00254 padding padding padding padding padding padding padding
// 00255 padding padding padding padding padding padding padding
// 00256 padding padding padding padding padding padding padding
// 00257 padding padding padding padding padding padding padding
// 00258 padding padding padding padding padding padding padding
// 00259 padding padding padding padding padding padding padding
// 00260 padding padding padding padding padding padding padding
// 00261 padding padding padding padding padding padding padding
// 00262 padding padding padding padding padding padding padding
// 00263 padding padding padding padding padding padding padding
// 00264 padding padding padding padding padding padding padding
// 00265 padding padding padding padding padding padding padding
// 00266 padding padding padding padding padding padding padding
// 00267 padding padding padding padding padding padding padding
// 00268 padding padding padding padding padding padding padding
// 00269 padding padding padding padding padding padding padding
// 00270 padding padding padding padding padding padding padding
// 00271 padding padding padding padding padding padding padding
// 00272 padding padding padding padding padding padding padding
// 00273 padding padding padding padding padding padding padding
// 00274 padding padding padding padding padding padding padding
// 00275 padding padding padding padding padding padding padding
// 00276 padding padding padding padding padding padding padding
// 00277 padding padding padding padding padding padding padding
// 00278 padding padding padding padding padding padding padding
// 00279 padding padding padding padding padding padding padding
// 00280 padding padding padding padding padding padding padding
// 00281 padding padding padding padding padding padding padding
// 00282 padding padding padding padding padding padding padding
// 00283 padding padding padding padding padding padding padding
// 00284 padding padding padding padding padding padding padding
// 00285 padding padding padding padding padding padding padding
// 00286 padding padding padding padding padding padding padding
// 00287 padding padding padding padding padding padding padding
// 00288 padding padding padding padding padding padding padding
// 00289 padding padding padding padding padding padding padding
// 00290 padding padding padding padding padding padding padding
// 00291 padding padding padding padding padding padding padding
// 00292 padding padding padding padding padding padding padding
// 00293 padding padding padding padding padding padding padding
// 00294 padding padding padding padding padding padding padding
// 00295 padding padding padding padding padding padding padding
// 00296 padding padding padding padding padding padding padding
// 00297 padding padding padding padding padding padding padding
// 00298 padding padding padding padding padding padding padding
// 00299 padding padding padding padding padding padding padding
