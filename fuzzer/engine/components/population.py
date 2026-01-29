#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from collections import deque


class Individuals(object):
    '''
    Descriptor for all individuals in population.
    '''
    def __init__(self, name):
        self.name = '_{}'.format(name)

    def __get__(self, instance, owner):
        return instance.__dict__[self.name]

    def __set__(self, instance, value):
        instance.__dict__[self.name] = value
        # Update flag.
        instance.update_flag()

class Population(object):
    # All individuals.
    individuals = Individuals('individuals')
    # seeds_individuals = Individuals('seed_individuals')

    def __init__(self, indv_template, indv_generator, size=100):
        '''
        Class for representing population in genetic algorithm.

        :param indv_template: A template individual to clone all the other
                              individuals in current population.

        :param size: The size of population, number of individuals in population.
        :type size: int

        '''
        # Population size.
        if size % 2 != 0:
            # raise ValueError('Population size must be an even number')
            size += 1
        self.size = size
        
        # Template individual.
        self.indv_template = indv_template

        # Generator individual.
        self.indv_generator = indv_generator

        # Container for all individuals.
        class IndvQueue:
            '''
            A queue-like proxy class using deque to contain all individuals,
            automatically updating the population._updated flag when modified.
            '''

            def __init__(self):
                self.queue = deque()

            def enqueue(self, item):
                '''Add an item to the queue.'''
                self.queue.append(item)

            def dequeue(self):
                '''Remove and return an item from the front of the queue.'''
                if self.queue:
                    item = self.queue.popleft()
                    return item
                else:
                    raise IndexError("dequeue from an empty queue")

            def peek(self):
                '''Return the front item without removing it.'''
                if self.queue:
                    return self.queue[0]
                else:
                    return None

            def is_empty(self):
                '''Check if the queue is empty.'''
                return len(self.queue) == 0

            def __len__(self):
                return len(self.queue)

            def clear(self):
                '''Clear the queue.'''
                self.queue.clear()

            def __repr__(self):
                return f"IndvQueue({list(self.queue)})"

            def insert_at(self, index, item):
                '''在队列的指定位置插入元素'''
                if index < 0:
                    raise IndexError("insert_at index out of range")
                elif index > len(self.queue):
                    self.queue.append(item)
                else:
                    self.queue.insert(index, item)

        #种子池改为用队列实现方便判断模糊测试的执行顺序。
        self._individuals = IndvQueue()
        self.seeds_individuals = IndvQueue()

    def init(self, seed_function_list,funname2hash,indvs=None):
        '''
        Initialize current population with individuals.

        :param indvs: Initial individuals in population, randomly initialized
                      individuals are created if not provided.
        :type indvs: list of Individual object
        '''
        IndvType = self.indv_template.__class__

        #如果没有则初始初始的种群，根据读写集来生成种子。预计，仅通过以下方法来生成，读写集分析继续向上来实现，这里直接接受
        if indvs is None:
            if seed_function_list is None or seed_function_list == []:
                while len(self._individuals) < self.size:
                    indv = IndvType(generator=self.indv_generator).init()
                    self._individuals.enqueue(indv)
            else:
                for function_list in seed_function_list:
                    indv = IndvType(generator=self.indv_generator).init(self.indv_generator.generate_individual_By_Functionlist(function_list,funname2hash))
                    self.individuals.enqueue(indv)
            # while len(self._individuals) < self.size:
            #     indv = IndvType(generator=self.indv_generator).init()
            #     self._individuals.enqueue(indv)
        else:
            # Check individuals.
            if len(indvs) != self.size:
                raise ValueError('Invalid individuals number')
            for indv in indvs:
                if not isinstance(indv, SessionIndividual):
                    raise ValueError('individual class must be Individual or a subclass of Individual')
            self.individuals = indvs

        return self
    
    def pre_init(self,indvs=None):
        '''
        Initialize current population with individuals.

        :param indvs: Initial individuals in population, randomly initialized
                      individuals are created if not provided.
        :type indvs: list of Individual object
        '''
        IndvType = self.indv_template.__class__

        #如果没有则初始初始的种群，根据读写集来生成种子。预计，仅通过以下方法来生成，读写集分析继续向上来实现，这里直接接受
        if indvs is None:
            while len(self._individuals) < self.size:
                indv = IndvType(generator=self.indv_generator).init()
                self._individuals.enqueue(indv)
        else:
            # Check individuals.
            if len(indvs) != self.size:
                raise ValueError('Invalid individuals number')
            for indv in indvs:
                if not isinstance(indv, SessionIndividual):
                    raise ValueError('individual class must be Individual or a subclass of Individual')
            self.individuals = indvs

        return self

    def add_seed(self, indv):
        if len(self.seeds_individuals) <= 2000:
            self.seeds_individuals.enqueue(indv)
        else:
            self.seeds_individuals.dequeue()
            self.seeds_individuals.enqueue(indv)
    
    def fill_individuals(self):
        while not self.seeds_individuals.is_empty():
            self._individuals.enqueue(self.seeds_individuals.dequeue())

    def new(self):
        '''
        Create a new emtpy population.
        '''
        return self.__class__(indv_template=self.indv_template, size=self.size)

    def __getitem__(self, key):
        '''
        Get individual by index.
        '''
        if key < 0 or key >= self.size:
            raise IndexError('Individual index({}) out of range'.format(key))
        return self.individuals[key]

    def __len__(self):
        '''
        Get length of population.
        '''
        return len(self.individuals)

    def best_indv(self, fitness):
        '''
        The individual with the best fitness.

        '''
        all_fits = self.all_fits(fitness)
        return max(self.individuals, key=lambda indv: all_fits[self.individuals.index(indv)])

    def worst_indv(self, fitness):
        '''
        The individual with the worst fitness.
        '''
        all_fits = self.all_fits(fitness)
        return min(self.individuals, key=lambda indv: all_fits[self.individuals.index(indv)])

    def max(self, fitness):
        '''
        Get the maximum fitness value in population.
        '''
        return max(self.all_fits(fitness))

    def min(self, fitness):
        '''
        Get the minimum value of fitness in population.
        '''
        return min(self.all_fits(fitness))

    def mean(self, fitness):
        '''
        Get the average fitness value in population.
        '''
        all_fits = self.all_fits(fitness)
        return sum(all_fits)/len(all_fits)

    def all_fits(self, fitness):
        '''
        Get all fitness values in population.
        '''
        return [fitness(indv) for indv in self.individuals]
