#pragma once
/* Host declarations of the userspace transport surface only. Not an SDK. */
#include <stddef.h>
#include <stdint.h>
typedef int kern_return_t;
typedef uint32_t io_connect_t,io_service_t,io_iterator_t,io_registry_entry_t,io_object_t,mach_port_t;
typedef const void *CFTypeRef,*CFStringRef,*CFMutableDictionaryRef,*CFAllocatorRef;
typedef unsigned long CFTypeID;
typedef const void *CFBooleanRef;
CFTypeID CFBooleanGetTypeID(void);
int CFBooleanGetValue(CFBooleanRef);
int CFStringHasSuffix(CFStringRef,CFStringRef);
kern_return_t IOConnectGetService(io_connect_t,io_service_t *);
#define kIOMasterPortDefault 0
#define kIOServicePlane "IOService"
#define kIORegistryIterateRecursively 1
#define IO_OBJECT_NULL 0
#define kCFAllocatorDefault ((CFAllocatorRef)0)
#define kCFStringEncodingUTF8 0x08000100
#define CFSTR(s) ((CFStringRef)(s))
#define KERN_SUCCESS 0
#define kIOReturnBadArgument -1
#define kIOReturnNotFound -2
#define kIOReturnBadMessageID -3
#define kIOReturnNotAttached -4
#define kIOReturnNoDevice -5
#define kIOReturnNotReady -6
CFMutableDictionaryRef IOServiceMatching(const char *);
io_service_t IOServiceGetMatchingService(mach_port_t,CFMutableDictionaryRef);
kern_return_t IOServiceOpen(io_service_t,mach_port_t,uint32_t,io_connect_t *);
kern_return_t IOServiceClose(io_connect_t);
kern_return_t IOObjectRelease(io_object_t);
kern_return_t IOConnectCallStructMethod(io_connect_t,uint32_t,const void *,size_t,void *,size_t *);
kern_return_t IORegistryEntryCreateIterator(io_registry_entry_t,const char *,uint32_t,io_iterator_t *);
io_object_t IOIteratorNext(io_iterator_t);
int IOObjectConformsTo(io_object_t,const char *);
CFTypeRef IORegistryEntryCreateCFProperty(io_registry_entry_t,CFStringRef,CFAllocatorRef,uint32_t);
CFTypeID CFGetTypeID(CFTypeRef);
CFTypeID CFStringGetTypeID(void);
int CFStringGetCString(CFStringRef,char *,long,uint32_t);
void CFRelease(CFTypeRef);
