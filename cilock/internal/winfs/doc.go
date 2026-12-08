// Package winfs holds the Windows file-system primitive cilock's private
// storage builds on: an open or create pinned to a parent handle that never
// follows a reparse point (OpenAt). cli (evidence directories) and nodeenroll
// (node state) share it, so both walk a path one handle at a time and a
// component swapped for a junction after it was judged is never followed. On
// other systems the package is empty.
package winfs
