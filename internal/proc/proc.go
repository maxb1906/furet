// Package proc liste les exécutables des processus en cours.
package proc

// Image est l'exécutable d'un processus.
type Image struct {
	PID  uint32 `json:"pid"`
	Name string `json:"name"`
	Path string `json:"path"`
}
